//! `deploy/install.sh` and `deploy/uninstall.sh` (external audit, Wave 3,
//! lab PR 194: DEP-016 NN-AUD-388, DEP-020 NN-AUD-440, DEP-012 NN-AUD-384).
//! The scripts refuse to run without root, so each test runs one part of
//! them under `bash`: a function block between its `# >>> name` and
//! `# <<< name` markers, or the stop section of a script with stub
//! `systemctl`, `rm`, `bpftool`, `sleep` and installed binaries first on
//! PATH and the pin root in a temporary directory. A stub `rm` refuses the
//! pin root until the stub `nn-admin` has opened the trusted-installer
//! window, as the anti-tamper does.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives one level below the repository root")
        .to_path_buf()
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The text between `# >>> name` and `# <<< name`, both markers included.
fn block(rel: &str, name: &str) -> String {
    let text = read(rel);
    let start = text
        .find(&format!("# >>> {name}"))
        .unwrap_or_else(|| panic!("{rel}: no `# >>> {name}` block"));
    let end_marker = format!("# <<< {name}");
    let end = text[start..]
        .find(&end_marker)
        .map(|i| start + i + end_marker.len())
        .unwrap_or_else(|| panic!("{rel}: `{name}` block not closed"));
    text[start..end].to_string()
}

/// From the first `from` to the first `to` after it (`to` excluded).
fn section(rel: &str, from: &str, to: &str) -> String {
    let text = read(rel);
    let start = text
        .find(from)
        .unwrap_or_else(|| panic!("{rel}: no `{from}`"));
    let end = text[start..]
        .find(to)
        .map(|i| start + i)
        .unwrap_or_else(|| panic!("{rel}: no `{to}` after `{from}`"));
    text[start..end].to_string()
}

/// `bash <file>` for a whole install script written into the case's
/// directory: install.sh is above the kernel's limit of one argument
/// (`MAX_ARG_STRLEN`, 128 KiB), so never `bash -c <script>`.
fn script_command(case: &Path, script: &str) -> Command {
    let file = case.join("install.sh");
    fs::write(&file, script).unwrap();
    let mut cmd = Command::new("bash");
    cmd.arg(file);
    cmd
}

/// A fresh directory for one case.
fn case_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("install-scripts")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A stub executable, written by a child process (`install -m 0755`), never
/// through a descriptor of this multi-threaded test process: a write
/// descriptor here is inherited by every child another test thread forks,
/// until that child's exec, and running the stub meanwhile fails with
/// ETXTBSY. Under the load of a full gates run beside two lab guests (lot
/// 2.4a), a stub `systemctl` written that way never ran: the call log was
/// empty and the slice test failed.
fn write_exec(path: &Path, body: &str) {
    let src = PathBuf::from(format!("{}.stub-src", path.display()));
    fs::write(&src, format!("#!/bin/sh\n{body}\n")).unwrap();
    let st = Command::new("install")
        .arg("-m")
        .arg("0755")
        .arg(&src)
        .arg(path)
        .status()
        .expect("install runs");
    assert!(st.success(), "install -m 0755 {}", path.display());
    fs::remove_file(&src).unwrap();
}

// ── DEP-016: SHA256SUMS lookup by name ───────────────────────────────────

/// `sums_expected NAME FILE` from install.sh: (exit status, stdout).
fn sums_expected(case: &str, sums: Option<&str>, name: &str) -> (i32, String) {
    let dir = case_dir(case);
    let file = dir.join("SHA256SUMS");
    if let Some(s) = sums {
        fs::write(&file, s).unwrap();
    }
    let script = format!(
        "set -euo pipefail\n{}\nsums_expected \"$1\" \"$2\"\n",
        block("deploy/install.sh", "sums_expected")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(name)
        .arg(&file)
        .output()
        .expect("bash runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
    )
}

/// External audit DEP-016 (NN-AUD-388): the tarball's name was a `grep -E`
/// pattern. Its dots matched any character, so the line of another file
/// listed first was taken for it (a spurious REFUSED), and a name with a
/// `+` was never found. It is compared as a string now, the binary-mode `*`
/// removed; two different checksums for one name are refused.
#[test]
fn sums_expected_matches_the_name_as_a_string() {
    let (a, b, c, d, e) = (
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64),
        "d".repeat(64),
        "e".repeat(64),
    );
    let sums = format!(
        "{a}  northnarrow-1X2.3-x86_64-linux.tar.gz\n\
         {b}  northnarrow-1.2.3-x86_64-linux.tar.gz\n\
         {c} *northnarrow-1.2.3+lab-x86_64-linux.tar.gz\n\
         {d}  northnarrow-1.2.3-x86_64-linux.tar.gz.sbom.cdx.json\n\
         {e}  old/northnarrow-0.9-x86_64-linux.tar.gz\n"
    );
    let found = |case: &str, name: &str| sums_expected(case, Some(&sums), name);
    assert_eq!(
        found("exact", "northnarrow-1.2.3-x86_64-linux.tar.gz"),
        (0, b.clone()),
        "the line of `…-1X2.3-…`, listed first, must not be taken for `…-1.2.3-…`"
    );
    assert_eq!(
        found("plus-binary", "northnarrow-1.2.3+lab-x86_64-linux.tar.gz"),
        (0, c),
        "a `+` in the name, a `*` before it"
    );
    for (case, name) in [
        ("prefix", "northnarrow-1.2.3"),
        ("path", "northnarrow-0.9-x86_64-linux.tar.gz"),
        ("pattern", ".*"),
        ("pattern2", "northnarrow-1.2.3-x86_64-linux.tar.gz.*"),
    ] {
        assert_eq!(found(case, name), (1, String::new()), "{case}: {name}");
    }

    let twice_same = format!("{b}  n.tar.gz\n{}  n.tar.gz\n", b.to_uppercase());
    assert_eq!(
        sums_expected("twice-same", Some(&twice_same), "n.tar.gz"),
        (0, b.clone()),
        "the same checksum twice (any case) is one checksum"
    );
    let twice_diff = format!("{b}  n.tar.gz\n{e}  n.tar.gz\n");
    assert_eq!(
        sums_expected("twice-different", Some(&twice_diff), "n.tar.gz"),
        (3, String::new()),
        "two different checksums for one name: refused, not the first"
    );
    let (rc, out) = sums_expected("missing-file", None, "n.tar.gz");
    assert!(
        rc != 0 && rc != 1 && rc != 3 && out.is_empty(),
        "{rc} {out}"
    );
}

/// verify_release takes the checksum from `sums_expected` and names each
/// refusal; the pattern lookup is gone.
#[test]
fn verify_release_uses_the_string_lookup() {
    let verify = section(
        "deploy/install.sh",
        "verify_release() {",
        "\nrequire_provenance_floor() {",
    );
    assert!(
        verify.contains("expected=$(sums_expected \"$(basename \"$tgz\")\" \"$sums\") || rc=$?"),
        "{verify}"
    );
    assert!(!verify.contains("grep -E"), "{verify}");
    for refusal in [
        "is not listed in",
        "more than once, with different checksums",
        "could not be read",
    ] {
        assert!(verify.contains(refusal), "{refusal}");
    }
}

// ── DEP-020: stale pins with both units stopped ─────────────────────────

/// External audit DEP-020 (NN-AUD-440): install.sh and uninstall.sh start
/// the installed agent for the window the same way.
#[test]
fn both_scripts_share_the_stale_pin_root_block() {
    let a = block("deploy/install.sh", "stale_pin_root");
    assert_eq!(a, block("deploy/uninstall.sh", "stale_pin_root"));
    assert!(
        a.contains("systemctl start northnarrow-agent.service"),
        "{a}"
    );
    assert!(!a.contains("northnarrow-watchdog.service"), "{a}");
    for (rel, me) in [
        ("deploy/install.sh", "install.sh"),
        ("deploy/uninstall.sh", "uninstall.sh"),
    ] {
        let text = read(rel);
        let set = text
            .find(&format!("NN_SELF={me}\n"))
            .unwrap_or_else(|| panic!("{rel}: NN_SELF={me}"));
        assert!(set < text.find("# >>> stale_pin_root").unwrap(), "{rel}");
    }
}

/// Named test (lot 359, the re-check 3 of #567, N4): both scripts remove
/// the pin root the same way — its lock (the directory bound onto itself)
/// unmounted first, a few stacked at most, then the directory; a pin root
/// that is no mount point is removed as before; one whose lock is refused
/// (no window) stays.
#[test]
fn both_scripts_unmount_the_pin_roots_lock_before_removing_it() {
    let a = block("deploy/install.sh", "rm_pin_root");
    assert_eq!(a, block("deploy/uninstall.sh", "rm_pin_root"));
    for rel in ["deploy/install.sh", "deploy/uninstall.sh"] {
        let text = read(rel);
        let after = &text[text.find("# <<< rm_pin_root").unwrap()..];
        assert!(
            !after.contains("rm -rf \"$BPFFS_ROOT\""),
            "{rel}: the pin root removed without its lock unmounted"
        );
        assert!(after.contains("rm_pin_root"), "{rel}");
    }
    for (case, mounted, umount_ok, removed) in [
        ("lock-none", 0, true, true),
        ("lock-one", 1, true, true),
        ("lock-two", 2, true, true),
        ("lock-refused", 1, false, false),
    ] {
        let dir = case_dir(&format!("rm-pin-root-{case}"));
        let stub = dir.join("stub");
        fs::create_dir_all(&stub).unwrap();
        let root = dir.join("pins");
        fs::create_dir_all(root.join("x")).unwrap();
        let calls = dir.join("calls");
        let count = dir.join("mounted");
        fs::write(&count, format!("{mounted}")).unwrap();
        // `mountpoint -q` answers from the count; `umount` lowers it (or is
        // refused); `rm` removes only what is no mount point any more
        write_exec(
            &stub.join("mountpoint"),
            &format!(
                "echo mountpoint >> {c}; n=$(cat {n}); [ \"$n\" -gt 0 ]",
                c = calls.display(),
                n = count.display()
            ),
        );
        write_exec(
            &stub.join("umount"),
            &format!(
                "echo \"umount $1\" >> {c}; {ok}",
                c = calls.display(),
                ok = if umount_ok {
                    format!("n=$(cat {n}); echo $((n-1)) > {n}", n = count.display())
                } else {
                    "exit 1".to_string()
                }
            ),
        );
        write_exec(
            &stub.join("rm"),
            &format!(
                "echo rm >> {c}; n=$(cat {n}); [ \"$n\" -gt 0 ] && exit 1; /bin/rm \"$@\"",
                c = calls.display(),
                n = count.display()
            ),
        );
        let script = format!(
            "BPFFS_ROOT={root}\n{a}\nrm_pin_root\n",
            root = root.display()
        );
        let out = Command::new("bash")
            .arg("-c")
            .arg(&script)
            .env("PATH", format!("{}:/usr/bin:/bin", stub.display()))
            .output()
            .unwrap();
        assert!(out.status.success(), "{case}: {out:?}");
        let seen = fs::read_to_string(&calls).unwrap_or_default();
        let umounts = seen.lines().filter(|l| l.starts_with("umount")).count();
        let first_rm = seen.lines().position(|l| l == "rm");
        let lines: Vec<&str> = seen.lines().collect();
        let last_umount = lines.iter().rposition(|l| l.starts_with("umount"));
        assert_eq!(root.exists(), !removed, "{case}: {seen}");
        if umount_ok {
            assert_eq!(umounts, mounted, "{case}: {seen}");
        }
        if let (Some(r), Some(u)) = (first_rm, last_umount) {
            assert!(u < r, "{case}: the lock unmounted after the rm: {seen}");
        }
    }
}

/// The host a stop section runs against: unit states, the pin root, the
/// key, and what the stubs saw.
/// The fake admin socket of a test host: a unix socket path must stay
/// under SUN_LEN (108 bytes), and CARGO_TARGET_TMPDIR on a CI runner is
/// already longer than that once a case directory is added — so the
/// socket lives in the system temp directory, named from the case's.
fn admin_socket_path(dir: &Path) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    dir.hash(&mut h);
    std::env::temp_dir().join(format!("nn194-{:016x}.sock", h.finish()))
}

struct Host {
    dir: PathBuf,
}

#[derive(Debug)]
struct Run {
    status: i32,
    stdout: String,
    stderr: String,
    calls: Vec<String>,
}

impl Run {
    fn called(&self, what: &str) -> usize {
        self.calls.iter().filter(|c| c.as_str() == what).count()
    }
    fn index(&self, what: &str) -> Option<usize> {
        self.calls.iter().position(|c| c.as_str() == what)
    }
}

impl Host {
    /// `running`: the units active (with a process in their cgroup);
    /// `pins`: a pin root left; `protected`: no window open yet.
    fn new(case: &str, running: &[&str], pins: bool, protected: bool) -> Host {
        let dir = case_dir(case);
        let stub = dir.join("stub");
        let bin = dir.join("bin");
        fs::create_dir_all(&stub).unwrap();
        fs::create_dir_all(&bin).unwrap();
        for u in ["northnarrow-agent", "northnarrow-watchdog"] {
            let cg = dir.join("cg").join(u);
            fs::create_dir_all(&cg).unwrap();
            let up = running.contains(&u);
            fs::write(
                dir.join(format!("state.{u}")),
                if up { "active\n" } else { "inactive\n" },
            )
            .unwrap();
            fs::write(cg.join("cgroup.procs"), if up { "4242\n" } else { "" }).unwrap();
        }
        if pins {
            fs::create_dir_all(dir.join("pins/maps")).unwrap();
            fs::write(dir.join("pins/maps/PROTECTED_PIDS"), "").unwrap();
        }
        if !protected {
            fs::write(dir.join("window"), "").unwrap();
        }
        fs::write(dir.join("own-ids"), "17\n").unwrap();
        fs::write(dir.join("key-role"), "trusted-installer\n").unwrap();
        fs::write(dir.join("key-norole"), "config-manage\n").unwrap();
        // systemctl: unit states in $T/state.<unit>, processes in
        // $T/cg/<unit>/cgroup.procs (ControlGroup points there through
        // /sys/fs/cgroup/../../..); a signal is delivered only inside the
        // window, as with the agent's PID-1 grant.
        write_exec(
            &stub.join("systemctl"),
            r#"T=$NN_TEST_DIR
echo "systemctl $*" >> "$T/calls"
cmd=$1; shift
q=; if [ "${1:-}" = --quiet ]; then q=1; shift; fi
case "$cmd" in
    is-active)
        u=${1%.service}; st=$(cat "$T/state.$u" 2>/dev/null || echo inactive)
        [ -n "$q" ] || echo "$st"
        [ "$st" = active ] ;;
    start)
        u=${1%.service}
        [ -e "$T/start-fails" ] && exit 1
        echo active > "$T/state.$u"; echo 4242 > "$T/cg/$u/cgroup.procs" ;;
    kill)
        u=${2%.service}
        # lot 2.4a: a window per process tree lifts nothing for PID 1
        [ -e "$T/window" ] && [ ! -e "$T/tree-window" ] || exit 1
        echo inactive > "$T/state.$u"; : > "$T/cg/$u/cgroup.procs" ;;
    show)
        u=${4%.service}
        # the fix round of #658: a running unit's main pid
        case "$2" in
            MainPID) [ "$(cat "$T/state.$u" 2>/dev/null)" = active ] && echo 4242 || echo 0 ;;
            # PID 1's view of the unit's dependencies and names
            WantedBy) echo multi-user.target ;;
            RequiredBy) echo ;;
            Names) echo "$u.service $u-alias.service" ;;
            *) echo "/../../..$T/cg/$u" ;;
        esac ;;
    is-enabled)
        u=${1%.service}; st=$(cat "$T/enabled.$u" 2>/dev/null || echo enabled)
        [ -n "$q" ] || echo "$st"
        [ "$st" = enabled ] ;;
    # lot 341: a disable is read back by is-enabled (one that does not take:
    # $T/disable-fails)
    disable) [ -e "$T/disable-fails" ] && exit 0
        for a; do case "$a" in --*) ;; *)
            u=${a%.service}
            # lot 2.4a: PID 1's removal of a link, live hooks, a window per
            # tree: only with the lease the agent armed (used up)
            if [ -d "$T/pins" ] && [ -e "$T/tree-window" ]; then
                [ -e "$T/lease.$u" ] || { echo "Failed to disable unit: Access denied" >&2; exit 1; }
                rm -f "$T/lease.$u"
            fi
            echo disabled > "$T/enabled.$u" ;;
        esac; done ;;
    # the fix round of #658: an enable takes (read back by is-enabled)
    enable) [ -e "$T/enable-fails" ] && exit 0
        for a; do case "$a" in --*) ;; *) echo enabled > "$T/enabled.${a%.service}" ;; esac; done ;;
    get-default) echo multi-user.target ;;
    list-dependencies)
        echo multi-user.target
        for u in northnarrow-agent northnarrow-watchdog; do
            st=$(cat "$T/enabled.$u" 2>/dev/null || echo enabled)
            [ "$st" = enabled ] && [ ! -e "$T/unwanted.$u" ] && echo "  $u.service"
        done
        exit 0 ;;
    *) exit 0 ;;
esac"#,
        );
        write_exec(
            &stub.join("rm"),
            r#"for a in "$@"; do
    case "$a" in
        "$NN_TEST_DIR"/pins*)
            if [ ! -e "$NN_TEST_DIR/window" ]; then
                echo "rm: cannot remove '$a': Operation not permitted" >&2; exit 1
            fi ;;
    esac
done
exec /bin/rm "$@""#,
        );
        write_exec(
            &stub.join("bpftool"),
            r#"if [ "$2" = show ] && [ "${3:-}" = id ]; then
    echo "Error: get by id ($4): No such file or directory" >&2; exit 255
fi
# lot 350: another product's LSM programs (systemd's RestrictFileSystems=)
[ "$2" = show ] && [ -z "${3:-}" ] && cat "$NN_TEST_DIR/foreign-lsm" 2>/dev/null
exit 0"#,
        );
        write_exec(&stub.join("sleep"), "exit 0");
        // lot 2.4a: the window's path, recorded in the system log
        write_exec(
            &stub.join("logger"),
            r#"echo "$*" >> "$NN_TEST_DIR/logged""#,
        );
        // lot 341: the host facts the support check reads — a supported
        // host (x86_64, systemd, BTF, the BPF LSM on, bpffs mounted)
        let host = dir.join("host");
        fs::create_dir_all(host.join("systemd")).unwrap();
        fs::write(host.join("btf"), "BTF").unwrap();
        fs::write(
            host.join("lsm"),
            "lockdown,capability,landlock,yama,apparmor,bpf\n",
        )
        .unwrap();
        fs::write(host.join("os-release"), "ID=ubuntu\nVERSION_ID=\"24.04\"\n").unwrap();
        write_exec(
            &stub.join("uname"),
            r#"case "${1:-}" in -m) cat "$NN_TEST_DIR/host/arch" 2>/dev/null || echo x86_64 ;; -r) echo 6.8.0-test ;; *) echo Linux ;; esac"#,
        );
        write_exec(
            &stub.join("mountpoint"),
            r#"[ ! -e "$NN_TEST_DIR/host/no-bpffs" ]"#,
        );
        // lot 278: `help trusted-installer-grant` names `--for-installer`
        // unless `$T/old-nn-admin` exists (an nn-admin older than the flag);
        // the grant records whether it was asked for an installer
        write_exec(
            &bin.join("nn-admin"),
            r#"# the fix round of #658: v0.1.1-alpha's command list (no installer-window)
if [ "${1:-}" = --help ]; then
    printf 'Commands:\n  trusted-installer-grant  x\n  status  x\n'; exit 0
fi
if [ "${2:-}" = --help ]; then
    case "$1" in trusted-installer-grant|status) exit 0 ;; *) exit 2 ;; esac
fi
echo "nn-admin $1" >> "$NN_TEST_DIR/calls"
if [ "$1" = help ] && [ "${2:-}" = trusted-installer-grant ]; then
    [ -e "$NN_TEST_DIR/old-nn-admin" ] || echo "      --for-installer   the grant is for the caller's tree"
    exit 0
fi
if [ "$1" = trusted-installer-grant ]; then
    k=; f=0; prev=
    for a in "$@"; do
        [ "$prev" = --key ] && k=$a
        if [ "$a" = --for-installer ]; then
            [ -e "$NN_TEST_DIR/old-nn-admin" ] && { echo "error: unexpected argument '--for-installer'" >&2; exit 2; }
            f=1
        fi
        prev=$a
    done
    grep -q trusted-installer "$k" || exit 1
    echo "$f" >> "$NN_TEST_DIR/for-installer"
    : > "$NN_TEST_DIR/window"
fi
# lot 341: a wedged agent answers nothing on its socket
if [ "$1" = status ] && [ -e "$NN_TEST_DIR/wedged" ]; then exit 1; fi
exit 0"#,
        );
        write_exec(
            &bin.join("northnarrow-agent"),
            "echo 'northnarrow-agent 0.0.1'",
        );
        Host { dir }
    }

    /// Lot 2.4a: an installed nn-admin that knows the window per process
    /// tree. `installer-window` opens it (`$T/tree-window`: PID 1's
    /// signals refused, a link's removal leased), `window-stop` is the
    /// member's controlled stop (both roles down; `$T/stop-refused`
    /// refuses it), `window-lease` is armed by a running agent only, and
    /// `window-run` records its command line (it does not run it here).
    fn tree_admin(&self) {
        // the running agent's pin root holds the window's member map
        if self.dir.join("pins").is_dir() {
            fs::write(self.dir.join("pins/TREE_MEMBERS"), "").unwrap();
        }
        write_exec(
            &self.dir.join("bin/nn-admin"),
            r#"T=$NN_TEST_DIR
if [ "${1:-}" = --help ]; then
    [ -e "$T/help-fails" ] && exit 1
    [ -e "$T/help-empty" ] && exit 0
    echo "Commands:"
    printf '  %s  x\n' trusted-installer-grant window-run installer-window window-stop window-lease status
    [ -e "$T/help-rc" ] && exit 3
    exit 0
fi
if [ "${2:-}" = --help ]; then
    case "$1" in
        trusted-installer-grant|window-run|installer-window|window-stop|window-lease|status) exit 0 ;;
        *) exit 2 ;;
    esac
fi
echo "nn-admin $*" >> "$T/calls"
case "$1" in
    trusted-installer-grant) : > "$T/window"; echo host-wide >> "$T/windows" ;;
    installer-window)
        grep -q trusted-installer "$3" || { echo "installer-window: refused (RoleDenied)" >&2; exit 7; }
        [ ! -e "$T/refuse-window" ] || { echo "installer-window: refused: $(cat "$T/refuse-window")" >&2; exit 9; }
        : > "$T/window"; : > "$T/tree-window"; echo tree >> "$T/windows"
        echo "installer-window: window 5 armed"; [ -e "$T/no-gen" ] || echo NN_WINDOW_GENERATION=5 ;;
    window-run) printf '%s\n' "$@" > "$T/window-run.args"; exit 0 ;;
    window-stop)
        if [ "${2:-}" = --restart ]; then
            # the agent's controlled restart: its next start closes the window
            [ -e "$T/tree-window" ] && [ -n "${NN_WINDOW_GENERATION:-}" ] || { echo "window-stop: refused (ActionFailed): the window ${NN_WINDOW_GENERATION:-} is not open" >&2; exit 9; }
            /bin/rm -f "$T/window" "$T/tree-window"; echo restart >> "$T/stop-gen"; exit 0
        fi
        [ -e "$T/tree-window" ] && [ -n "${NN_WINDOW_GENERATION:-}" ] && [ ! -e "$T/stop-refused" ] || { echo "window-stop: refused" >&2; exit 9; }
        echo "$NN_WINDOW_GENERATION" >> "$T/stop-gen"
        for u in northnarrow-agent northnarrow-watchdog; do echo inactive > "$T/state.$u"; : > "$T/cg/$u/cgroup.procs"; done ;;
    window-lease)
        [ -e "$T/tree-window" ] && [ "$(cat "$T/state.northnarrow-agent")" = active ] && [ ! -e "$T/lease-refused" ] || { echo "window-lease: refused" >&2; exit 9; }
        echo "$3" >> "$T/leased"
        u=${3##*/}; : > "$T/lease.${u%.service}" ;;
    status) [ -e "$T/wedged" ] && exit 1 ;;
esac
exit 0"#,
        );
    }

    /// Lot 2.4a: our units' enablement links, under `$T/links`.
    fn links(&self) {
        let wants = self.dir.join("links/multi-user.target.wants");
        fs::create_dir_all(&wants).unwrap();
        for u in ["northnarrow-agent", "northnarrow-watchdog"] {
            let _ = std::os::unix::fs::symlink(
                format!("/etc/systemd/system/{u}.service"),
                wants.join(format!("{u}.service")),
            );
        }
    }

    /// Lot 2.4a: a variable of the run's environment.
    fn set_env(&self, k: &str, v: &str) {
        let path = self.dir.join("env");
        let mut text = fs::read_to_string(&path).unwrap_or_default();
        text.push_str(&format!("{k}={v}\n"));
        fs::write(path, text).unwrap();
    }

    fn file(&self, name: &str) -> String {
        fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }

    fn socket(&self) -> std::os::unix::net::UnixListener {
        let path = admin_socket_path(&self.dir);
        let _ = std::fs::remove_file(&path);
        std::os::unix::net::UnixListener::bind(path).unwrap()
    }

    fn pins_left(&self) -> bool {
        self.dir.join("pins").exists()
    }

    fn run(&self, prelude: &str, body: &str) -> Run {
        let t = &self.dir;
        let script = format!(
            "set -euo pipefail\nT='{t}'\n{prelude}\n{body}\necho \"RESULT ok\"\n",
            t = t.display()
        );
        let path = format!(
            "{}:{}",
            t.join("stub").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = Command::new("bash");
        cmd.arg("-c").arg(script);
        // lot 2.4a: the case's own environment only (a CI runner's has more
        // variables than a window's exec rule reads), and what it adds
        cmd.env_clear().env("HOME", t);
        for (k, v) in fs::read_to_string(t.join("env"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_once('='))
        {
            cmd.env(k, v);
        }
        let out = cmd
            .env("PATH", path)
            .env("NN_TEST_DIR", t)
            .env("OWN_IDS_FILE", t.join("own-ids"))
            .env("LSM_DRAIN_TIMEOUT", "2")
            .env("ADMIN_SOCKET", admin_socket_path(t))
            .env("ADMIN_SOCKET_WAIT", "2")
            .output()
            .expect("bash runs");
        let calls = fs::read_to_string(t.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect();
        Run {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            calls,
        }
    }

    /// install.sh from its unit stop to the end of the running-install
    /// part, with `mode` (full, stop) and `--upgrade`/`--grant-key`.
    fn install(&self, mode: &str, upgrade: bool, key: Option<&str>) -> Run {
        self.install_from(mode, upgrade, key, "$T/bin/northnarrow-agent")
    }

    /// [`Self::install`] with the tree's agent at `agent_bin`.
    fn install_from(&self, mode: &str, upgrade: bool, key: Option<&str>, agent_bin: &str) -> Run {
        self.install_with(mode, upgrade, key, agent_bin, "")
    }

    /// [`Self::install_from`] with `extra` (shell) set before the run.
    fn install_with(
        &self,
        mode: &str,
        upgrade: bool,
        key: Option<&str>,
        agent_bin: &str,
        extra: &str,
    ) -> Run {
        let body = section(
            "deploy/install.sh",
            "stop_nn_unit() {",
            "if [[ $MODE == stop ]]; then\n    # $PKG_RESTART_FILE hands",
        );
        let prelude = format!(
            "{}\nMODE={mode}; UPGRADE={}; GRANT_KEY={}\n\
             BIN_DIR=$T/bin; AGENT_BIN={agent_bin}\n\
             PKG_RESTART_FILE=$T/pkg-restart; PKG_ROLLED_BACK_FILE=$T/pkg-rolled-back; BPFFS_ROOT=$T/pins\n\
             RUN_DIR=$T/run; ROLLBACK_LOCK=$RUN_DIR/upgrade-rollback.lock\n{}\n{HOST_FACTS}\n{extra}",
            section("deploy/install.sh", "NN_SCRIPT_ENV=(", "\n\n"),
            u8::from(upgrade),
            key.map(|k| format!("$T/{k}")).unwrap_or_default(),
            block("deploy/install.sh", "rollback_lock"),
        );
        let after = "echo \"RESULT restart=[${UNITS_TO_RESTART[*]:-}]\"";
        self.run(&prelude, &format!("{body}\n{after}"))
    }

    /// uninstall.sh from `log()` to its step 2 (the pin root's removal).
    fn uninstall(&self, package: bool, key: Option<&str>) -> Run {
        self.uninstall_with(package, key, "")
    }

    /// [`Self::uninstall`] with `extra` (shell) set before the run.
    fn uninstall_with(&self, package: bool, key: Option<&str>, extra: &str) -> Run {
        self.uninstall_to(package, key, extra, "# ── 2. LSM programs")
    }

    /// Lot 350: [`Self::uninstall_with`] through the section before `end`.
    fn uninstall_to(&self, package: bool, key: Option<&str>, extra: &str, end: &str) -> Run {
        let body = section("deploy/uninstall.sh", "log() {", end);
        let prelude = format!(
            "{}\nPURGE=0; YES=1; PACKAGE={}; GRANT_KEY={}\n\
             BIN_DIR=$T/bin; UNIT_DIR=$T/units; ETC_DIR=$T/etc; STATE_DIR=$T/state; BPFFS_ROOT=$T/pins\n\
             AT_BOOT=0; ANSWER_TIMEOUT=2; FINISH_DIR=$T/finish; FINISH_UNIT=northnarrow-uninstall.service\n\
             DROPIN_ROOT=$T/dropins; RUN_DIR=$T/run; SELF_SCRIPT=$T/uninstall-self.sh\n\
             NN_SCRIPT_PATH=$T/uninstall-self.sh; NN_ARGS=(); ENABLE_LINK_ROOT=$T/links\n{extra}",
            section("deploy/uninstall.sh", "NN_SCRIPT_ENV=(", "\n\n"),
            u8::from(package),
            key.map(|k| format!("$T/{k}")).unwrap_or_default(),
        );
        self.run(&prelude, &body)
    }
}

/// Lot 341: the support check's facts in the case's directory, and the
/// default of a fresh install (the units started).
const HOST_FACTS: &str = "HOST_BTF=$T/host/btf; HOST_LSM=$T/host/lsm; \
     HOST_SYSTEMD_DIR=$T/host/systemd; HOST_OS_RELEASE=$T/host/os-release; HOST_BPFFS=$T/host; \
     ENABLE_AT_BOOT=1; STAGE_ROOT=$T; ENABLE_LINK_ROOT=$T/links; \
     NN_SCRIPT_PATH=$T/install-self.sh; NN_ARGS=()";

const START_AGENT: &str = "systemctl start northnarrow-agent.service";
const START_WATCHDOG: &str = "systemctl start northnarrow-watchdog.service";
const GRANT: &str = "nn-admin trusted-installer-grant";

/// External audit DEP-020 (NN-AUD-440): both units stopped, the last
/// agent's pin root still protected. The window branch for this case asked
/// for an active agent and never ran: `--upgrade --grant-key` ended in
/// "PROTECTED". The installed agent is started for the window now (its unit
/// only), stopped again with the pin root removed, and not restarted.
#[test]
fn install_starts_the_agent_for_the_window_on_stale_pins() {
    for mode in ["full", "stop"] {
        let host = Host::new(&format!("install-stale-{mode}"), &[], true, true);
        let _sock = host.socket();
        let r = host.install(mode, true, Some("key-role"));
        assert_eq!(r.status, 0, "{mode}: {r:#?}");
        assert_eq!(r.called(START_AGENT), 1, "{mode}: {r:#?}");
        assert_eq!(r.called(START_WATCHDOG), 0, "{mode}: {r:#?}");
        assert!(r.index(START_AGENT) < r.index(GRANT), "{mode}: {r:#?}");
        assert!(!host.pins_left(), "{mode}: the pin root must be gone");
        assert!(
            r.stdout.contains("RESULT restart=[]"),
            "{mode}: not restarted: {r:#?}"
        );
        assert!(
            !host.dir.join("pkg-restart").exists(),
            "{mode}: the package's restart list must stay empty"
        );
        assert_eq!(
            fs::read_to_string(host.dir.join("state.northnarrow-agent")).unwrap(),
            "inactive\n",
            "{mode}: the agent ends as it was"
        );
    }
}

/// Without a key nothing is started and nothing changes; the refusal
/// names both ways out. Lot 2.4c (S3): the second way out is the one that
/// works with the hooks pinned — a boot with both units masked on the
/// kernel command line —, never `systemctl disable`, which those hooks
/// refuse since lot 2.3a (the enablement links are protected).
#[test]
fn install_on_stale_pins_without_a_key_names_the_ways_out() {
    let host = Host::new("install-stale-nokey", &[], true, true);
    let r = host.install("full", true, None);
    assert_eq!(r.status, 1, "{r:#?}");
    assert_eq!(r.called(START_AGENT), 0, "{r:#?}");
    assert!(host.pins_left());
    for hint in [
        "--grant-key",
        "reboot normally",
        "systemd.mask=northnarrow-agent.service systemd.mask=northnarrow-watchdog.service",
        "--no-enable",
    ] {
        assert!(r.stderr.contains(hint), "{hint}: {r:#?}");
    }
    assert!(
        !r.stderr.contains("systemctl disable northnarrow-agent"),
        "{r:#?}"
    );
}

/// Named test (lot 2.4c, S3): no message of our scripts names `systemctl
/// disable` of our units as the operator's way out — since lot 2.3a the
/// pinned hooks refuse it (the enablement links are protected, with both
/// units stopped too). Each points at the exit that works: the masked boot
/// (`masked_boot_help`, one text in both scripts' shared block). The
/// guide says the same.
#[test]
fn no_script_names_systemctl_disable_as_the_way_out_with_the_hooks_pinned() {
    for rel in [
        "deploy/install.sh",
        "deploy/uninstall.sh",
        "deploy/release/pkg/preinst.sh",
        "deploy/release/pkg/postinst.sh",
        "deploy/release/pkg/prerm.sh",
        "deploy/release/pkg/postrm.sh",
        "deploy/release/pkg/posttrans.sh",
    ] {
        for (n, line) in read(rel).lines().enumerate() {
            let l = line.trim_start();
            let said =
                l.starts_with("echo ") || l.starts_with("logger ") || l.starts_with("printf ");
            assert!(
                !(said && l.contains("systemctl disable northnarrow")),
                "{rel}:{}: {line}",
                n + 1
            );
            assert!(
                !(said && l.contains("disable both units, reboot")),
                "{rel}:{}: {line}",
                n + 1
            );
        }
    }
    let shared = block("deploy/install.sh", "masked_boot");
    assert_eq!(shared, block("deploy/uninstall.sh", "masked_boot"));
    assert!(shared.contains("masked_boot_help() {"), "{shared}");
    assert!(
        shared.contains(
            "systemd.mask=northnarrow-agent.service systemd.mask=northnarrow-watchdog.service"
        ),
        "{shared}"
    );
    // every place that names the exit calls the one text
    let install = read("deploy/install.sh");
    for f in [
        "stale_pin_root_help() {",
        "nn_rollback_resume() {",
        "txn_stuck() {",
    ] {
        let body = &install[install.find(f).unwrap_or_else(|| panic!("{f}"))..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains("masked_boot_help "), "{f}: {body}");
    }
    let resume = section("deploy/install.sh", "txn_write_resume() {", "\n}\n");
    // every function: masked_boot_help and nn_units_masked_at_boot among them
    assert!(resume.contains("\n        declare -f\n"), "{resume}");
    let uninstall = read("deploy/uninstall.sh");
    assert!(
        uninstall.contains(
            "section 3.10, branch B: archive first, then\" >&2\n        masked_boot_help "
        ),
        "uninstall.sh: the protected-pins refusal names the masked boot"
    );
    let guide = read("docs/operator/INSTALL_UPGRADE_UNINSTALL.md");
    assert!(
        !guide.contains("sudo systemctl disable northnarrow-agent northnarrow-watchdog"),
        "the guide still gives `systemctl disable` as a step"
    );
    assert!(
        !guide.contains("enablement links are not\nprotected"),
        "the guide still says the enablement links are not protected"
    );
    assert!(guide.contains("The exit with the hooks pinned"));
}

/// Named test (lot 2.4c, S3): `rollback.sh` run in the boot the exit names
/// (both units masked on the kernel command line, where neither can start)
/// restores the previous files and the enablement, writes the rollback
/// marker, starts nothing and says to reboot normally; in a boot that does
/// not mask them it starts them and checks them, as before.
#[test]
fn rollback_sh_in_the_masked_boot_restores_and_leaves_the_start_to_the_next_boot() {
    for (case, cmdline, masked) in [
        (
            "stuck-masked",
            "BOOT_IMAGE=/vmlinuz ro systemd.mask=northnarrow-agent.service systemd.mask=northnarrow-watchdog.service quiet\n",
            true,
        ),
        (
            "stuck-masked-short",
            "ro systemd.mask=northnarrow-agent systemd.mask=northnarrow-watchdog\n",
            true,
        ),
        (
            "stuck-unmasked",
            "BOOT_IMAGE=/vmlinuz ro systemd.mask=other.service quiet\n",
            false,
        ),
        (
            "stuck-near",
            "ro systemd.mask=northnarrow-agent.services\n",
            false,
        ),
    ] {
        let lab = Lab::new(case);
        lab.install_old();
        let before = lab.snapshot();
        lab.binaries(
            "new",
            Build {
                agent_fail: "start-pinned",
                ..NEW
            },
        );
        let r = lab.upgrade();
        assert_eq!(r.status, 4, "{case}: {r:#?}");
        assert!(
            r.stderr.contains("systemd.mask=northnarrow-agent.service"),
            "{case}: {r:#?}"
        );
        assert!(
            !r.stderr.contains("systemctl disable northnarrow"),
            "{case}: {r:#?}"
        );
        let script = lab.txn_entries()[0].join("rollback.sh");
        let text = fs::read_to_string(&script).unwrap();
        assert!(
            text.contains("# systemd.mask=") || text.contains("#   systemd.mask="),
            "{text}"
        );
        // the masked boot: bpffs and every process gone
        fs::remove_dir_all(lab.root.join("pins")).unwrap();
        for u in ["northnarrow-agent", "northnarrow-watchdog"] {
            fs::write(lab.root.join(format!("state.{u}")), "inactive\n").unwrap();
            fs::write(lab.root.join("cg").join(u).join("cgroup.procs"), "").unwrap();
        }
        let cmdline_file = lab.case.join("cmdline");
        fs::write(&cmdline_file, cmdline).unwrap();
        let mut cmd = resume_command(&script);
        lab.env(&mut cmd);
        cmd.env("NN_CMDLINE_FILE", &cmdline_file);
        let r2 = lab.finish(cmd);
        assert_eq!(r2.status, 0, "{case}: {r2:#?}");
        assert!(last_reload_gated(&r2.calls.join("\n")), "{case}: {r2:#?}");
        let diff = snapshot_diff(&before, &lab.snapshot());
        assert!(diff.is_empty(), "{case}: {diff:#?}");
        assert_eq!(
            lab.audit_rows("upgrade_rolled_back").len(),
            usize::from(!masked),
            "{case}"
        );
        if masked {
            assert!(r2.stdout.contains("reboot normally"), "{case}: {r2:#?}");
            assert!(
                lab.logged().contains(
                    "rollback.sh: northnarrow-agent 0.0.2 rolled back to northnarrow-agent 0.0.1"
                ),
                "{case}: {}",
                lab.logged()
            );
            assert!(
                started(&r2, "northnarrow-agent").is_empty(),
                "{case}: {r2:#?}"
            );
            assert!(
                started(&r2, "northnarrow-watchdog").is_empty(),
                "{case}: {r2:#?}"
            );
        } else {
            assert_eq!(
                started(&r2, "northnarrow-agent"),
                ["northnarrow-agent 0.0.1"],
                "{case}: {r2:#?}"
            );
            assert!(
                r2.stdout.contains("rolled back to northnarrow-agent 0.0.1"),
                "{case}: {r2:#?}"
            );
        }
    }
}

/// A pin root nothing protects any more (or one an operator's window
/// already opened) is removed without starting anything.
#[test]
fn install_removes_unprotected_stale_pins_without_starting_the_agent() {
    let host = Host::new("install-stale-open", &[], true, false);
    let r = host.install("full", false, None);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(r.called(START_AGENT), 0, "{r:#?}");
    assert!(!host.pins_left());
}

/// The started agent cannot be stopped without the window: a refused grant
/// or an agent that does not start is an explicit failure.
#[test]
fn install_on_stale_pins_reports_a_refused_grant_or_a_failed_start() {
    let host = Host::new("install-stale-norole", &[], true, true);
    let _sock = host.socket();
    let r = host.install("full", true, Some("key-norole"));
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("keeps running"), "{r:#?}");
    assert!(host.pins_left());

    let host = Host::new("install-stale-nostart", &[], true, true);
    fs::write(host.dir.join("start-fails"), "").unwrap();
    let r = host.install("full", true, Some("key-role"));
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("did not start"), "{r:#?}");
    assert!(r.stderr.contains("reboot"), "{r:#?}");
    assert!(host.pins_left());

    let host = Host::new("install-stale-nosocket", &[], true, true);
    let r = host.install("full", true, Some("key-role"));
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("did not appear"), "{r:#?}");
    assert_eq!(r.called(GRANT), 0, "{r:#?}");
}

/// Lot 273d (the lab's round 13): an upgrade of units that run but are not
/// enabled — or enabled and pulled in by no boot target — would leave a host
/// whose next boot starts no agent; it is refused before anything changes:
/// no window asked for, nothing stopped.
#[test]
fn an_upgrade_of_units_the_boot_would_not_start_is_refused() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    for (case, file, want) in [
        (
            "disabled",
            "enabled.northnarrow-agent",
            "northnarrow-agent.service is disabled (systemctl is-enabled)",
        ),
        (
            "unwanted",
            "unwanted.northnarrow-watchdog",
            "northnarrow-watchdog.service is enabled but not pulled in by the default target multi-user.target",
        ),
        // the review of #497 (D5, M6): enabled for this boot only
        (
            "runtime",
            "enabled.northnarrow-agent",
            "northnarrow-agent.service is enabled-runtime (systemctl is-enabled)",
        ),
    ] {
        let host = Host::new(&format!("install-boot-{case}"), &both, true, true);
        let marker = host.dir.join(file);
        fs::write(
            &marker,
            match case {
                "disabled" => "disabled\n",
                "runtime" => "enabled-runtime\n",
                _ => "",
            },
        )
        .unwrap();
        let r = host.install("full", true, Some("key-role"));
        assert_eq!(r.status, 1, "{case}: {r:#?}");
        assert!(
            r.stderr.contains(&format!("REFUSED — {want}")),
            "{case}: {r:#?}"
        );
        assert!(r.stderr.contains("Nothing was changed."), "{case}: {r:#?}");
        assert!(
            r.stderr.contains(
                "install.sh:   systemctl enable northnarrow-agent northnarrow-watchdog\n"
            ),
            "{case}: the exact command to run: {r:#?}"
        );
        assert_eq!(r.called(GRANT), 0, "{case}: {r:#?}");
        assert!(
            !r.calls.iter().any(|c| c.starts_with("systemctl kill")),
            "{case}: {r:#?}"
        );
        assert_eq!(
            fs::read_to_string(host.dir.join("state.northnarrow-agent")).unwrap(),
            "active\n",
            "{case}: still running"
        );
    }
}

/// The re-review of #497 (RR2): the drop-ins of our units' directories
/// the tree's agent would quarantine are listed and the run refused before
/// anything is stopped — unless the operator accepts their move
/// (`--accept-dropin-quarantine`: the tree's agent moves them, then the
/// upgrade goes on); a move that fails refuses it too. The check runs once
/// the window is open (R009, lot 278), or with no agent left (an install
/// over stopped units); a tree agent without the check (an older
/// release) is a warning.
#[test]
fn the_operator_s_drop_ins_the_agent_would_quarantine_refuse_the_run_unless_accepted() {
    const CHECK: &str = "tree-agent --own-dropins check";
    const MOVE: &str = "tree-agent --own-dropins quarantine";
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let d = "/etc/systemd/system/northnarrow-agent.service.d";
    let tree_agent = |host: &Host, check_rc: u8, move_rc: u8| {
        let tree = host.dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        write_exec(
            &tree.join("northnarrow-agent"),
            &format!(
                r#"case "$*" in
    --version) echo 'northnarrow-agent 0.0.2' ;;
    "--own-dropins check")
        echo "tree-agent $*" >> "$NN_TEST_DIR/calls"
        [ {check_rc} = 3 ] && printf '%s\n' \
            "would move {d}/10-pin.conf: found by the installer's check, sets CPUAffinity=0: fewer than the host's online ones" \
            "would move {d}/override.conf: found by the installer's check, EnvironmentFile=/etc/default/northnarrow-agent lies outside /etc/northnarrow/" \
            "cannot judge {d}/90-x.conf: unverifiable (lot 2.4c: the handed line of #666)"
        exit {check_rc} ;;
    "--own-dropins quarantine")
        echo "tree-agent $*" >> "$NN_TEST_DIR/calls"
        echo "moved {d}/10-pin.conf -> /var/lib/northnarrow/quarantine/dropins/1-x: found by the installer's check"
        exit {move_rc} ;;
esac
exit 0"#
            ),
        );
        "$T/tree/northnarrow-agent"
    };
    let running = |r: &Run, host: &Host, case: &str| {
        assert!(
            !r.calls.iter().any(|c| c.starts_with("systemctl kill")),
            "{case}: {r:#?}"
        );
        assert_eq!(
            fs::read_to_string(host.dir.join("state.northnarrow-agent")).unwrap(),
            "active\n",
            "{case}: still running"
        );
    };
    // listed and refused, nothing stopped; the window the run opened named
    let host = Host::new("install-dropins-refused", &both, true, true);
    let bin = tree_agent(&host, 3, 0);
    let r = host.install_from("full", true, Some("key-role"), bin);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.index(GRANT) < r.index(CHECK), "{r:#?}");
    for want in [
        &format!(
            "install.sh:   {d}/10-pin.conf: found by the installer's check, sets CPUAffinity=0"
        ),
        &format!(
            "install.sh:   {d}/override.conf: found by the installer's check, EnvironmentFile=/etc/default/northnarrow-agent lies outside"
        ),
        &format!("install.sh:   cannot judge {d}/90-x.conf: unverifiable"),
        "REFUSED — remove them",
        "--accept-dropin-quarantine",
        "Nothing was changed (the trusted-installer window this run opened ends at its deadline).",
    ] {
        assert!(r.stderr.contains(want), "{want}: {r:#?}");
    }
    assert_eq!(r.called(MOVE), 0, "{r:#?}");
    running(&r, &host, "refused");

    // accepted: the tree's agent moves them, the upgrade goes on
    let host = Host::new("install-dropins-accepted", &both, true, true);
    let bin = tree_agent(&host, 3, 0);
    let r = host.install_with(
        "full",
        true,
        Some("key-role"),
        bin,
        "ACCEPT_DROPIN_QUARANTINE=1",
    );
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(r.index(CHECK) < r.index(MOVE), "{r:#?}");
    assert!(
        r.stdout.contains(&format!(
            "install.sh: moved {d}/10-pin.conf -> /var/lib/northnarrow/quarantine/dropins/"
        )),
        "{r:#?}"
    );

    // accepted, but a move failed: refused, nothing stopped
    let host = Host::new("install-dropins-move-failed", &both, true, true);
    let bin = tree_agent(&host, 3, 1);
    let r = host.install_with(
        "full",
        true,
        Some("key-role"),
        bin,
        "ACCEPT_DROPIN_QUARANTINE=1",
    );
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("a drop-in could not be moved"), "{r:#?}");
    running(&r, &host, "move failed");

    // none: the upgrade goes on, nothing moved
    let host = Host::new("install-dropins-none", &both, true, true);
    let bin = tree_agent(&host, 0, 0);
    let r = host.install_from("full", true, Some("key-role"), bin);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!((r.called(CHECK), r.called(MOVE)), (1, 0), "{r:#?}");

    // an older tree agent with no such check: a warning
    let host = Host::new("install-dropins-older", &both, true, true);
    let bin = tree_agent(&host, 2, 0);
    let r = host.install_from("full", true, Some("key-role"), bin);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        r.stderr
            .contains("could not judge the drop-ins of its units' directories (exit 2)"),
        "{r:#?}"
    );

    // an install over stopped units: checked with no agent to judge the
    // exec, no window to name
    let host = Host::new("install-dropins-stopped", &[], false, true);
    let bin = tree_agent(&host, 3, 0);
    let r = host.install_from("full", false, None, bin);
    assert_eq!(r.status, 1, "{r:#?}");
    assert_eq!(r.called(GRANT), 0, "{r:#?}");
    assert!(
        r.stderr.contains("install.sh: Nothing was changed.\n"),
        "{r:#?}"
    );
}

/// The coordinator's decision on #497's `NN_` drop-ins: the agent's `NN_`
/// settings in its units' drop-ins are kept configuration — listed by the
/// upgrade, never a refusal (an operator of the exec policy upgrades).
#[test]
fn an_upgrade_lists_the_agent_s_nn_settings_as_kept_configuration() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("install-dropins-kept", &both, true, true);
    let tree = host.dir.join("tree");
    fs::create_dir_all(&tree).unwrap();
    write_exec(
        &tree.join("northnarrow-agent"),
        r#"case "$*" in
    --version) echo 'northnarrow-agent 0.0.2' ;;
    "--own-dropins check") echo "would keep NN_EXEC_POLICY=audit set by /etc/systemd/system/northnarrow-agent.service.d/40-policy.conf"; exit 0 ;;
esac
exit 0"#,
    );
    let r = host.install_from("full", true, Some("key-role"), "$T/tree/northnarrow-agent");
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(r.stdout.contains("install.sh: kept configuration in the drop-ins of the agent's own units (each setting signed by the agent):"), "{r:#?}");
    assert!(r.stdout.contains("install.sh:   NN_EXEC_POLICY=audit set by /etc/systemd/system/northnarrow-agent.service.d/40-policy.conf"), "{r:#?}");
    assert!(!r.stderr.contains("REFUSED"), "{r:#?}");
}

/// A running install still takes the upgrade path: nothing extra started,
/// both units restarted at the end; without --upgrade it is refused.
#[test]
fn install_on_a_running_host_is_unchanged() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("install-running", &both, true, true);
    let r = host.install("full", true, Some("key-role"));
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(r.called(START_AGENT), 0, "{r:#?}");
    assert!(
        r.stdout
            .contains("RESULT restart=[northnarrow-watchdog northnarrow-agent]"),
        "{r:#?}"
    );
    assert!(!host.pins_left());

    let host = Host::new("install-running-noupgrade", &both, true, true);
    let r = host.install("full", false, Some("key-role"));
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("Re-run with --upgrade"), "{r:#?}");
    assert!(host.pins_left());
}

/// Lot 278: the upgrade opens the trusted-installer window before it
/// executes anything from its tree (the new agent's `--version`, which the
/// running agent's R009 judges): the window is granted to the script's
/// shell, and R009 records that tree at Low. A refused run (no `--upgrade`)
/// opens no window and executes nothing from the tree; an install over
/// stopped units reads the version with no agent left to judge it.
#[test]
fn install_opens_the_window_before_it_executes_its_tree() {
    const TREE: &str = "tree-agent --version";
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let tree_agent = |host: &Host| {
        let tree = host.dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        write_exec(
            &tree.join("northnarrow-agent"),
            r#"echo "tree-agent $*" >> "$NN_TEST_DIR/calls"; echo 'northnarrow-agent 0.0.2'"#,
        );
        "$T/tree/northnarrow-agent"
    };
    let host = Host::new("install-window-first", &both, true, true);
    let bin = tree_agent(&host);
    let r = host.install_from("full", true, Some("key-role"), bin);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(r.called(TREE), 1, "{r:#?}");
    assert!(r.index(GRANT) < r.index(TREE), "{r:#?}");
    // Lot 354 (F2b-2): each side with its build (the binary's SHA-256)
    let line = r
        .stdout
        .lines()
        .find(|l| l.contains("UPGRADE — installed:"))
        .unwrap_or_else(|| panic!("no UPGRADE line: {r:#?}"));
    assert!(
        line.contains("installed: northnarrow-agent 0.0.1 (sha256 ")
            && line.contains(") → new: northnarrow-agent 0.0.2 (sha256 "),
        "{line}"
    );

    let host = Host::new("install-window-first-refused", &both, true, true);
    let bin = tree_agent(&host);
    let r = host.install_from("full", false, None, bin);
    assert_eq!(r.status, 1, "{r:#?}");
    assert_eq!((r.called(GRANT), r.called(TREE)), (0, 0), "{r:#?}");

    let host = Host::new("install-window-first-stopped", &[], false, true);
    let bin = tree_agent(&host);
    let r = host.install_from("full", false, None, bin);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!((r.called(GRANT), r.called(TREE)), (0, 1), "{r:#?}");
}

/// Lot 354 (pre-alpha checks, F2b-2): an upgrade between two builds of the
/// same version said "0.0.1 → 0.0.1". Each side now names its build: the
/// release's (`Build:` of the tree's README-RELEASE.md) and the start of
/// the agent binary's SHA-256 — different binaries, different hashes; the
/// same binary is said to be the same build.
#[test]
fn the_upgrade_line_tells_two_builds_of_one_version_apart() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    for (case, same) in [
        ("upgrade-builds-differ", false),
        ("upgrade-builds-same", true),
    ] {
        let host = Host::new(case, &both, true, true);
        let tree = host.dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        let installed = fs::read(host.dir.join("bin/northnarrow-agent")).unwrap();
        if same {
            fs::write(tree.join("northnarrow-agent"), &installed).unwrap();
            fs::set_permissions(
                tree.join("northnarrow-agent"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        } else {
            write_exec(
                &tree.join("northnarrow-agent"),
                "echo 'northnarrow-agent 0.0.1' # another build",
            );
        }
        fs::write(
            tree.join("README-RELEASE.md"),
            "NorthNarrow\nBuild:     v0.0.1-rc2-1913-g03879ade — 2026-11-14T00:00:00Z\n",
        )
        .unwrap();
        let r = host.install_with(
            "full",
            true,
            Some("key-role"),
            "$T/tree/northnarrow-agent",
            "REPO_ROOT=$T/tree",
        );
        assert_eq!(r.status, 0, "{r:#?}");
        let line = r
            .stdout
            .lines()
            .find(|l| l.contains("UPGRADE — installed:"))
            .unwrap_or_else(|| panic!("no UPGRADE line: {r:#?}"));
        let sha = |side: &str| -> String {
            let at = line.find(side).unwrap_or_else(|| panic!("{side}: {line}"));
            let rest = &line[at..];
            let s = rest.find("sha256 ").unwrap_or_else(|| panic!("{line}")) + 7;
            rest[s..s + 12].to_string()
        };
        let (old, new) = (sha("installed:"), sha("→ new:"));
        assert!(old.chars().all(|c| c.is_ascii_hexdigit()), "{line}");
        assert!(
            line.contains(
                "→ new: northnarrow-agent 0.0.1 (build v0.0.1-rc2-1913-g03879ade, sha256 "
            ),
            "{line}"
        );
        assert_eq!(old == new, same, "{line}");
        assert_eq!(
            r.stdout.contains("the same build as the one installed"),
            same,
            "{r:#?}"
        );
    }
}

/// Lot 278: install.sh executes the tree's agent only in `tree_version`,
/// which runs only where its window is open or no agent judges it (the
/// harness above), and none of the tree's other binaries at all: no line
/// names `$AGENT_BIN`, `$WATCHDOG_BIN`, `$NN_ADMIN_BIN` or `$SCAN_BIN` —
/// quoted or not, braced or not (review of #493, M12b) — in a command's
/// place (the line's start, after `;`, `&&`, `||`, `|`, `$(`, `(`, `exec`,
/// …: second review, M12c/M12d), and a line naming one as an argument
/// copies it, checks it exists, compares its age or prints it.
#[test]
fn install_executes_the_tree_s_agent_only_in_tree_version() {
    let text = read("deploy/install.sh");
    let body = section("deploy/install.sh", "tree_version() {", "\n}\n");
    // lot 2.4a: the tree's agent runs from its root-owned staged copy
    // (`$TREE_AGENT`), never from the tree a user unpacked
    assert!(
        body.contains("new_ver=$(exec \"$TREE_AGENT\" --version"),
        "{body}"
    );
    // the re-review of #497 (RR2): the drop-in check, and the quarantine
    // the operator accepted, are the tree's agent's too, run the same way
    assert!(
        body.contains("DROPINS_FOUND=$(exec \"$TREE_AGENT\" --own-dropins check"),
        "{body}"
    );
    let quarantine = section("deploy/install.sh", "tree_dropins_quarantine() {", "\n}\n");
    assert!(
        quarantine.contains("DROPINS_MOVED=$(exec \"$TREE_AGENT\" --own-dropins quarantine"),
        "{quarantine}"
    );
    let stage = section("deploy/install.sh", "stage_tree_agent() {", "\n}\n");
    assert!(
        stage.contains("for root in $STAGE_ROOT; do")
            && stage.contains("exec_allowed_under \"$root\" || continue")
            && stage.contains("d=$(mktemp -d \"$root/nn-install-stage.XXXXXX\") && break")
            && stage.contains("chmod 0700 \"$d\"")
            && stage.contains("install -m 0755 \"$AGENT_BIN\" \"$d/northnarrow-agent\"")
            && stage.contains("TREE_AGENT=\"$d/northnarrow-agent\""),
        "{stage}"
    );
    assert!(
        body.trim_start()
            .starts_with("tree_version() {\n    if ! stage_tree_agent; then")
    );
    assert!(
        quarantine.contains("    stage_tree_agent || "),
        "{quarantine}"
    );
    let start = text.find("tree_version() {").unwrap();
    let end = start + body.len();
    let q_start = text.find("tree_dropins_quarantine() {").unwrap();
    let q_end = q_start + quarantine.len();
    let mut at = 0;
    for (n, line) in text.lines().enumerate() {
        let here = at;
        at += line.len() + 1;
        let l = line.trim_start();
        if l.starts_with('#') {
            continue;
        }
        let mentions = tree_binary_mentions(l);
        if mentions.is_empty() {
            continue;
        }
        let in_tree_version = (start..end).contains(&here) || (q_start..q_end).contains(&here);
        for m in &mentions {
            // lot 2.4a: none runs, not even in tree_version (its copy does)
            assert!(
                !m.runs(),
                "install.sh:{}: runs the tree's ${}: {line}",
                n + 1,
                m.var
            );
            let names_it = l.starts_with("install ")
                || l.starts_with("require_file ")
                || l.starts_with("for staged in ")
                || l.starts_with("echo ")
                || m.after.starts_with(':')
                || m.after.starts_with(" ]]") && l.contains(" -nt ");
            assert!(
                names_it || in_tree_version,
                "install.sh:{}: may execute a binary of the tree: {line}",
                n + 1
            );
        }
    }
    // the scan sees every spelling, and every command's place
    for (line, runs) in [
        ("new_ver=$($AGENT_BIN --version)", vec![true]),
        ("x=$(\"${AGENT_BIN}\" -V)", vec![true]),
        ("$NN_ADMIN_BIN status && \"$SCAN_BIN\" -h", vec![true, true]),
        (
            "echo \"x\"; new_ver=$(\"$AGENT_BIN\" --version)",
            vec![true],
        ),
        ("install -d /tmp && \"$AGENT_BIN\" --version", vec![true]),
        ("echo \"stale: $AGENT_BIN is older\"", vec![false]),
        ("install -m 755 \"$AGENT_BIN\" \"$BIN_DIR/x\"", vec![false]),
        ("\"$SCAN_BIN:northnarrow-scan\"; do", vec![false]),
        ("$AGENT_BINARY_DIR/x", vec![]),
    ] {
        let got: Vec<bool> = tree_binary_mentions(line)
            .iter()
            .map(|m| m.runs())
            .collect();
        assert_eq!(got, runs, "{line}");
    }
}

/// A tree binary a shell line names, what precedes it and what follows it
/// (a closing quote skipped).
struct Mention<'a> {
    var: &'static str,
    before: &'a str,
    after: &'a str,
}

impl Mention<'_> {
    /// In a command's place: the line's start, or after a separator or a
    /// word that starts a command — not a `VAR:name` word of a list.
    fn runs(&self) -> bool {
        if self.after.starts_with(':') {
            return false;
        }
        let b = self.before.trim_end().trim_end_matches('"').trim_end();
        b.is_empty()
            || ["$(", "(", ";", "&&", "||", "|", "`", "!", "{"]
                .iter()
                .any(|s| b.ends_with(s))
            || [
                "exec", "then", "do", "else", "eval", "command", "env", "nohup", "sudo",
            ]
            .iter()
            .any(|w| b == *w || b.ends_with(&format!(" {w}")) || b.ends_with(&format!("({w}")))
    }
}

/// The tree binaries a shell line names — `$VAR` (not a longer name) or
/// `${VAR}` — in the order they appear.
fn tree_binary_mentions(line: &str) -> Vec<Mention<'_>> {
    let mut out = Vec::new();
    for var in ["AGENT_BIN", "WATCHDOG_BIN", "NN_ADMIN_BIN", "SCAN_BIN"] {
        for form in [format!("${{{var}}}"), format!("${var}")] {
            let mut from = 0;
            while let Some(i) = line[from..].find(&form) {
                let at = from + i;
                let after = &line[at + form.len()..];
                from = at + form.len();
                if !form.ends_with('}')
                    && after
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    continue;
                }
                out.push((
                    at,
                    Mention {
                        var,
                        before: &line[..at],
                        after: after.strip_prefix('"').unwrap_or(after),
                    },
                ));
            }
        }
    }
    out.sort_by_key(|(at, _)| *at);
    out.into_iter().map(|(_, m)| m).collect()
}

/// Lot 278 (reviews of #493, note a): the scripts ask for their windows
/// for their own tree — every grant they run passes `--for-installer` when
/// the installed nn-admin knows it, and the plain grant when it does not
/// (the first upgrade to it) — and a grant by hand names no installer.
#[test]
fn the_scripts_ask_for_their_windows_as_installers() {
    for script in ["deploy/install.sh", "deploy/uninstall.sh"] {
        let text = read(script);
        let grants: Vec<&str> = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && !l.trim_start().starts_with("echo "))
            .filter(|l| l.contains("nn-admin\" trusted-installer-grant"))
            .collect();
        assert!(!grants.is_empty(), "{script}: no grant");
        for l in grants {
            assert!(
                l.contains(
                    "\"$BIN_DIR/nn-admin\" trusted-installer-grant ${for_installer[@]+\"${for_installer[@]}\"}"
                ),
                "{script}: a grant not for the script's tree: {l}"
            );
        }
        assert!(
            text.contains(
                "$(\"$BIN_DIR/nn-admin\" help trusted-installer-grant 2>/dev/null || true)"
            ),
            "{script}: asks the installed nn-admin whether it knows the flag"
        );
    }
    // the upgrade's window, asked as the installer — and with an nn-admin
    // older than the flag, the plain grant (the window still opens)
    for (old, want) in [(false, "1"), (true, "0")] {
        let both = ["northnarrow-agent", "northnarrow-watchdog"];
        let host = Host::new(&format!("install-for-installer-{old}"), &both, true, true);
        if old {
            fs::write(host.dir.join("old-nn-admin"), "").unwrap();
        }
        let r = host.install("full", true, Some("key-role"));
        assert_eq!(r.status, 0, "{r:#?}");
        let asked = fs::read_to_string(host.dir.join("for-installer")).unwrap();
        assert!(
            asked.lines().all(|l| l == want) && !asked.is_empty(),
            "{asked:?}"
        );
        let host = Host::new(&format!("uninstall-for-installer-{old}"), &both, true, true);
        if old {
            fs::write(host.dir.join("old-nn-admin"), "").unwrap();
        }
        let r = host.uninstall(false, Some("key-role"));
        assert_eq!(r.status, 0, "{r:#?}");
        let asked = fs::read_to_string(host.dir.join("for-installer")).unwrap();
        assert!(
            asked.lines().all(|l| l == want) && !asked.is_empty(),
            "{asked:?}"
        );
    }
}

/// uninstall.sh, same case: the agent is started for the window before
/// anything is disabled; without a key it stops with nothing changed.
#[test]
fn uninstall_starts_the_agent_for_the_window_on_stale_pins() {
    let host = Host::new("uninstall-stale", &[], true, true);
    let _sock = host.socket();
    let r = host.uninstall(false, Some("key-role"));
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(r.called(START_AGENT), 1, "{r:#?}");
    let grant = r.index(GRANT).expect("window opened");
    assert!(r.index(START_AGENT) < Some(grant), "{r:#?}");
    let disable = r
        .index("systemctl disable northnarrow-agent.service")
        .expect("agent disabled");
    assert!(grant < disable, "{r:#?}");
    // step 2 (the pin root's removal, inside the window) is not run here
    assert_eq!(
        fs::read_to_string(host.dir.join("state.northnarrow-agent")).unwrap(),
        "inactive\n",
        "the agent started for the window is stopped again"
    );

    let host = Host::new("uninstall-stale-nokey", &[], true, true);
    let r = host.uninstall(false, None);
    assert_eq!(r.status, 1, "{r:#?}");
    assert_eq!(r.called(START_AGENT), 0, "{r:#?}");
    assert!(
        !r.calls.iter().any(|c| c.starts_with("systemctl disable")),
        "{r:#?}"
    );
    assert!(
        r.stderr.contains("--grant-key") && r.stderr.contains("reboot"),
        "{r:#?}"
    );

    // --package: the package manager removed the agent; nothing is started
    let host = Host::new("uninstall-stale-package", &[], true, true);
    let r = host.uninstall(true, None);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(r.called(START_AGENT), 0, "{r:#?}");
}

/// A running, protected host without the window: the units used to be
/// disabled while their stop was refused, and the script then stopped at
/// the pin root. It stops before any disable now.
#[test]
fn uninstall_disables_nothing_when_the_stop_is_refused() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("uninstall-refused", &both, true, true);
    let r = host.uninstall(false, None);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        !r.calls.iter().any(|c| c.starts_with("systemctl disable")),
        "{r:#?}"
    );
    assert!(
        r.stderr.contains("nothing was disabled or removed"),
        "{r:#?}"
    );
    assert!(
        r.stderr.contains("northnarrow-watchdog northnarrow-agent"),
        "{r:#?}"
    );

    let host = Host::new("uninstall-window", &both, true, true);
    let r = host.uninstall(false, Some("key-role"));
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(r.called(START_AGENT), 0, "{r:#?}");
    for u in both {
        assert_eq!(
            r.called(&format!("systemctl disable {u}.service")),
            1,
            "{u}: {r:#?}"
        );
    }
}

// ── DEP-012: the private keys an uninstall leaves ───────────────────────

fn kept_report(case: &str, etc_key: bool, root_key: bool) -> String {
    let dir = case_dir(case);
    fs::create_dir_all(dir.join("etc")).unwrap();
    fs::create_dir_all(dir.join("state")).unwrap();
    if etc_key {
        fs::write(dir.join("etc/admin.key"), "k").unwrap();
    }
    if root_key {
        fs::write(dir.join("root-key"), "k").unwrap();
    }
    let script = format!(
        "set -euo pipefail\nETC_DIR=$1/etc; STATE_DIR=$1/state; BOOTSTRAP_KEY=$1/root-key\n{}\nkept_report\n",
        block("deploy/uninstall.sh", "kept_report")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// Lot M19 (the review of #678, P2-3): the upgrade's switch renames each
/// staged binary and unit over the installed one. On XFS the rename is
/// journaled before the data written just before it: a power loss in the
/// next seconds brought the new name back empty, the units already
/// enabled. Each staged file is fsync'd before the renames and the
/// directories after them; `fsync_paths` itself syncs what it is given and
/// never stops the install.
#[test]
fn the_upgrade_switch_fsyncs_each_staged_file_before_its_rename() {
    let src = read("deploy/install.sh");
    let at = src
        .find("echo \"install.sh: switching binaries and units (rename)\"")
        .expect("the switch");
    let switch = &src[at..at + src[at..].find("\nfi\n").expect("end of the switch")];
    let before = switch
        .find("fsync_paths \"${switched[@]/%/.nn-new}\"")
        .expect("fsync of the staged files");
    let rename = switch
        .find("mv -fT \"$f.nn-new\" \"$f\"")
        .expect("the rename");
    let after = switch
        .find("fsync_paths \"$BIN_DIR\" \"$UNIT_DIR\"")
        .expect("fsync of the directories");
    assert!(before < rename && rename < after, "{switch}");
    assert_eq!(
        switch.matches("mv -fT").count(),
        1,
        "one rename site: {switch}"
    );
    let defined = src.find("# >>> fsync_paths").expect("fsync_paths block");
    assert!(defined < at, "fsync_paths is defined before the switch");

    let dir = case_dir("fsync-paths");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.nn-new"), "x").unwrap();
    let run = |args: &str| {
        Command::new("bash")
            .arg("-c")
            .arg(format!(
                "set -euo pipefail\n{}\nfsync_paths {args}\necho done\n",
                block("deploy/install.sh", "fsync_paths")
            ))
            .current_dir(&dir)
            .output()
            .expect("bash runs")
    };
    let ok = run("a.nn-new .");
    assert!(
        ok.status.success() && String::from_utf8_lossy(&ok.stdout).contains("done"),
        "{ok:?}"
    );
    assert!(ok.stderr.is_empty(), "{ok:?}");
    let missing = run("gone.nn-new");
    assert!(
        missing.status.success(),
        "a failed fsync is said, never fatal: {missing:?}"
    );
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("WARNING — fsync of gone.nn-new"),
        "{missing:?}"
    );
}

/// Lot M19 (the review of #678, P2-2): a fresh install that found a stale
/// bootstrap key wrote its new key beside it (`<path>.<n>`). The uninstall
/// names it among the private keys it leaves, and `--purge` removes it —
/// numbered siblings only, never another file that shares the prefix.
#[test]
fn the_admin_key_written_beside_a_stale_one_is_named_and_purged() {
    let dir = case_dir("kept-numbered");
    fs::create_dir_all(dir.join("etc")).unwrap();
    fs::create_dir_all(dir.join("state")).unwrap();
    for f in [
        "root-key",
        "root-key.1",
        "root-key.12",
        "root-key.bak",
        "root-key.1x",
    ] {
        fs::write(dir.join(f), "k").unwrap();
    }
    let run = |blocks: &str| {
        let script = format!(
            "set -euo pipefail\nETC_DIR=$1/etc; STATE_DIR=$1/state; BOOTSTRAP_KEY=$1/root-key\n\
             log() {{ echo \"$*\"; }}\n{}\n{blocks}\n",
            block("deploy/uninstall.sh", "kept_report")
        );
        let out = Command::new("bash")
            .arg("-c")
            .arg(script)
            .arg("bash")
            .arg(&dir)
            .output()
            .expect("bash runs");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let out = run("kept_report");
    for k in ["root-key ", "root-key.1 ", "root-key.12 "] {
        assert!(
            out.contains(&format!("/{k} (admin PRIVATE key")),
            "{k}: {out}"
        );
    }
    assert_eq!(out.matches("PRIVATE key").count(), 3, "{out}");
    let purge = block("deploy/uninstall.sh", "purge_admin_keys");
    let out = run(&purge);
    assert_eq!(out.matches("PURGE: removing").count(), 3, "{out}");
    for (f, kept) in [
        ("root-key", false),
        ("root-key.1", false),
        ("root-key.12", false),
        ("root-key.bak", true),
        ("root-key.1x", true),
    ] {
        assert_eq!(dir.join(f).exists(), kept, "{f}");
    }
}

/// External audit DEP-012 (NN-AUD-384): an install older than lab PR 96
/// left its bootstrap private key in /etc/northnarrow, which an uninstall
/// without --purge keeps; the summary named only /root/northnarrow-admin.key.
#[test]
fn uninstall_names_every_private_key_it_leaves() {
    let out = kept_report("kept-legacy", true, false);
    assert!(
        out.lines()
            .any(|l| l.contains("/etc/admin.key") && l.contains("PRIVATE key")),
        "{out}"
    );
    let out = kept_report("kept-both", true, true);
    assert_eq!(out.matches("PRIVATE key").count(), 2, "{out}");
    let out = kept_report("kept-none", false, false);
    assert!(!out.contains("PRIVATE key"), "{out}");
    assert!(out.contains("/etc ") && out.contains("/state "), "{out}");
}

/// `uninstall.sh --help` (no root needed) prints the whole usage, the key
/// option included.
#[test]
fn uninstall_help_names_the_grant_key() {
    let out = Command::new("bash")
        .arg(repo_root().join("deploy/uninstall.sh"))
        .arg("--help")
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    for want in ["--grant-key KEY", "--purge", "--package", "Same BIN_DIR"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    assert!(!text.contains("set -euo pipefail"), "{text}");
}

/// The re-check 1 of #560 (I; ratchet): `uninstall.sh --help` lists every
/// status the script exits with (`exit N` as a command: at a line's start,
/// after `;`, `||`, `&&`, `{`) in its "Exit codes:" paragraph — exit 4 (a
/// contained process left) was missing there.
#[test]
fn uninstall_help_lists_every_exit_code() {
    let path = repo_root().join("deploy/uninstall.sh");
    let out = Command::new("bash")
        .arg(&path)
        .arg("--help")
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    let start = text.find("Exit codes:").expect("an Exit codes paragraph");
    let para = &text[start..];
    let para = &para[..para.find("\n\n").unwrap_or(para.len())];
    let para = para.split_whitespace().collect::<Vec<_>>().join(" ");
    let src = fs::read_to_string(&path).unwrap();
    let mut codes = std::collections::BTreeSet::new();
    for line in src.lines().filter(|l| !l.trim_start().starts_with('#')) {
        for (at, _) in line.match_indices("exit ") {
            let before = line[..at].trim_end();
            let command = before.is_empty()
                || ["; ", "||", "&&", "{"]
                    .iter()
                    .any(|p| before.ends_with(p.trim_end()));
            let n: String = line[at + 5..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if command && !n.is_empty() {
                codes.insert(n);
            }
        }
    }
    assert!(codes.contains("4") && codes.contains("3"), "{codes:?}");
    for n in &codes {
        assert!(
            para.contains(&format!(": {n} ")) || para.contains(&format!("; {n} ")),
            "exit {n} not in --help's Exit codes: {para}"
        );
    }
}

// ── FIMR-016: control-surface files dated by their write ─────────────────

/// `install_bait SRC DST` from install.sh, with a stub `install` first on
/// PATH that drops the `-o`/`-g` owner (the test is not root): (exit
/// status, stdout).
fn install_bait(case: &Path, src: &Path, dst: &Path) -> (i32, String) {
    let bin = case.join("bin");
    fs::create_dir_all(&bin).unwrap();
    write_exec(
        &bin.join("install"),
        "args=''\nwhile [ $# -gt 0 ]; do\n  case $1 in -o|-g) shift 2 ;; *) args=\"$args '$1'\"; shift ;; esac\ndone\neval \"exec /usr/bin/install $args\"",
    );
    let script = format!(
        "set -euo pipefail\n{}\ninstall_bait \"$1\" \"$2\"\n",
        block("deploy/install.sh", "install_bait")
    );
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(src)
        .arg(dst)
        .env("PATH", path)
        .output()
        .expect("bash runs");
    assert!(out.stderr.is_empty() || out.status.success(), "{out:?}");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

fn mtime_secs(p: &Path) -> i64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p).unwrap().mtime()
}

/// External audit FIMR-016 (NN-AUD-290): every bait said
/// `last_modified=2026-02-15T09:30:00Z` whenever it was written. The
/// install fills the template's empty `last_modified=` line with the time
/// of the write, and the file's mtime is that same second; every other
/// line is the template's. A reinstall over a file that holds its template
/// (the date aside) leaves it alone — BUG-020's skip, date and mtime kept —
/// and a file that differs is written again.
#[test]
fn install_bait_dates_the_file_by_its_write_and_skips_an_unchanged_one() {
    let case = case_dir("install-bait");
    for name in ["kill_switch.conf", "pause.flag"] {
        let src = repo_root().join("configs/honeypot-baits").join(name);
        let template = fs::read_to_string(&src).unwrap();
        assert!(template.lines().any(|l| l == "last_modified="), "{name}");
        let dst = case.join(name);
        let before = jiff::Timestamp::now().as_second();
        let (rc, out) = install_bait(&case, &src, &dst);
        assert_eq!(rc, 0, "{out}");
        assert!(out.contains("writing control-surface file"), "{out}");
        let written = fs::read_to_string(&dst).unwrap();
        let stamp = written
            .lines()
            .find_map(|l| l.strip_prefix("last_modified="))
            .unwrap()
            .to_string();
        let dated = nn_evidence::time::parse_rfc3339(&stamp)
            .unwrap_or_else(|| panic!("{name}: {stamp:?}: not an RFC 3339 time"))
            .unix_seconds();
        assert!(stamp.ends_with('Z') && stamp.len() == 20, "{stamp}");
        assert_eq!(dated, mtime_secs(&dst), "{name}: the date is the mtime");
        assert!(dated >= before && dated <= jiff::Timestamp::now().as_second());
        let undated = |t: &str| {
            t.lines()
                .filter(|l| !l.starts_with("last_modified="))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(undated(&written), undated(&template), "{name}");

        // Reinstall of the same template: skipped, date and mtime kept.
        let old = filetime_back(&dst);
        let (rc, out) = install_bait(&case, &src, &dst);
        assert_eq!(rc, 0, "{out}");
        assert!(out.contains("already matches — skip (BUG-020)"), "{out}");
        assert_eq!(fs::read_to_string(&dst).unwrap(), written);
        assert_eq!(mtime_secs(&dst), old);

        // A file in an older wording is written again.
        fs::write(&dst, template.replace("# NorthNarrow", "# Northnarrow")).unwrap();
        let (rc, out) = install_bait(&case, &src, &dst);
        assert_eq!(rc, 0, "{out}");
        assert!(out.contains("writing control-surface file"), "{out}");
        assert_eq!(
            undated(&fs::read_to_string(&dst).unwrap()),
            undated(&template)
        );
    }
}

/// Moves `p`'s mtime one hour back (`touch -d`), so that a rewrite would
/// show; returns it in seconds.
fn filetime_back(p: &Path) -> i64 {
    let back = mtime_secs(p) - 3600;
    let ok = Command::new("touch")
        .arg("-m")
        .arg("-d")
        .arg(format!("@{back}"))
        .arg(p)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    back
}

// ── Lab PR 216 (capability C23): /run/northnarrow and the failure handler ──

/// Static review C-43 / G-06: install.sh created `/run/northnarrow` 0755
/// while the units declare `RuntimeDirectoryMode=0700`; the agent's next
/// start corrected it, every run of install.sh opened it again. The section
/// runs against a stub `install` that records its arguments.
#[test]
fn install_creates_the_run_directory_0700() {
    let dir = case_dir("run-dir-mode");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    write_exec(&bin.join("install"), r#"echo "$*" >> "$NN_TEST_LOG""#);
    let log = dir.join("install.log");
    // Lab PR 220: `RUN_DIR` is set (overridable) at the top of install.sh;
    // the section starts at the directory's creation.
    let body = section(
        "deploy/install.sh",
        "# Lab PR 216 (static review C-43 / G-06): 0700",
        "declare -A HONEYPOT_BAIT_DIRS",
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(&body)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("RUN_DIR", "/run/northnarrow")
        .env("NN_TEST_LOG", &log)
        .output()
        .expect("bash runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let calls = fs::read_to_string(&log).unwrap();
    assert_eq!(calls.trim(), "-d -m 0700 -o root -g root /run/northnarrow");
    assert!(String::from_utf8_lossy(&out.stdout).contains("mode 0700"));
}

/// The watchdog unit's `OnFailure=` handler ships wherever the units do:
/// install.sh requires and installs it (rewritten for `BIN_DIR` like the
/// others) and removes the install.sh copy when a package takes over,
/// uninstall.sh removes it, the packages carry it, and the tarball's
/// `deploy/systemd` copy includes it.
#[test]
fn the_watchdog_failure_handler_ships_with_the_units() {
    const UNIT: &str = "northnarrow-watchdog-failed.service";
    assert!(repo_root().join("deploy/systemd").join(UNIT).is_file());
    let install = read("deploy/install.sh");
    assert!(install.contains(&format!(
        "WATCHDOG_FAILED_UNIT_SRC=\"$REPO_ROOT/deploy/systemd/{UNIT}\""
    )));
    assert!(install.contains("require_file \"$WATCHDOG_FAILED_UNIT_SRC\""));
    // Lab PR 220: staged beside the installed unit, then renamed over it
    // with the others (and backed up for a rollback).
    assert!(install.contains(&format!(
        "install_unit \"$WATCHDOG_FAILED_UNIT_SRC\" \"$UNIT_DIR/{UNIT}.nn-new\""
    )));
    assert!(install.contains(
        "\"$UNIT_DIR/northnarrow-watchdog-failed.service\" \"$UNIT_DIR/northnarrow.slice\"; do"
    ));
    assert!(install.contains(
        "for f in northnarrow-agent northnarrow-watchdog northnarrow-watchdog-failed; do echo \"$UNIT_DIR/$f.service\"; done"
    ));
    assert!(
        install.contains(&format!("/etc/systemd/system/{UNIT}")),
        "package migration"
    );
    let uninstall = read("deploy/uninstall.sh");
    assert!(
        uninstall.contains(
            "for u in northnarrow-agent northnarrow-watchdog northnarrow-watchdog-failed; do"
        ),
        "uninstall.sh removes the handler unit"
    );
    let packages = read("deploy/release/mk-packages.sh");
    assert!(packages.contains(
        "for u in northnarrow-agent northnarrow-watchdog northnarrow-watchdog-failed; do"
    ));
    assert!(
        packages.contains(&format!("/usr/lib/systemd/system/{UNIT}\n")),
        "rpm %files"
    );
    assert!(read("deploy/release/mk-tarball.sh").contains("deploy/systemd"));
}

/// Lot 273d (the review of #492): the units' slice of their own ships,
/// switches and leaves with them — `system.slice.d` no longer reaches the
/// agent and the watchdog — and both units name it.
#[test]
fn the_units_slice_ships_with_the_units() {
    const SLICE: &str = "northnarrow.slice";
    let unit = read(&format!("deploy/systemd/{SLICE}"));
    for want in ["[Slice]", "RefuseManualStop=yes", "IgnoreOnIsolate=yes"] {
        assert!(unit.contains(want), "{want}");
    }
    for u in ["northnarrow-agent.service", "northnarrow-watchdog.service"] {
        assert!(
            read(&format!("deploy/systemd/{u}")).contains("\nSlice=northnarrow.slice\n"),
            "{u}"
        );
    }
    let install = read("deploy/install.sh");
    for want in [
        "SLICE_UNIT_SRC=\"$REPO_ROOT/deploy/systemd/northnarrow.slice\"",
        "require_file \"$SLICE_UNIT_SRC\"",
        "install_unit \"$SLICE_UNIT_SRC\" \"$UNIT_DIR/northnarrow.slice.nn-new\"",
        "\"$UNIT_DIR/northnarrow.slice\"; do",
        "    echo \"$UNIT_DIR/northnarrow.slice\"",
        "/etc/systemd/system/northnarrow.slice; do",
    ] {
        assert!(install.contains(want), "{want}");
    }
    let uninstall = read("deploy/uninstall.sh");
    assert!(uninstall.contains("rm -f \"$UNIT_DIR/northnarrow.slice\""));
    assert!(uninstall.contains("\"$DROPIN_ROOT/northnarrow.slice.d\""));
    let packages = read("deploy/release/mk-packages.sh");
    assert!(packages.contains(
        "install -m 0644 deploy/systemd/northnarrow.slice \"$root/usr/lib/systemd/system/northnarrow.slice\""
    ));
    assert!(
        packages.contains("/usr/lib/systemd/system/northnarrow.slice\n"),
        "rpm %files"
    );
    assert!(
        read(".github/workflows/release.yml").contains("usr/lib/systemd/system/northnarrow.slice")
    );
    // the slice's drop-in directories, made empty for the agent to register
    // NOCREATE
    assert!(read("deploy/systemd/northnarrow-agent.service").contains(
        "/etc/systemd/system/northnarrow.slice.d /run/systemd/system/northnarrow.slice.d"
    ));
}

// ── Lab PR 220: the transactional upgrade and the blocking provenance ────
//
// install.sh as a whole, run as the test user: the one `require_root` call
// left out, every host path pointed into the case directory, and stubs
// first on PATH for what touches the host. The stubs keep the anti-tamper's
// rules: while a pin root exists and no trusted-installer window is open,
// a write, rename or removal under the agent's binaries, units, `/etc`,
// state, drop-ins or pins is refused, and so is PID 1's signal to the
// units; an agent start rolls a new session (the window closes). A start
// runs the binary the installed unit names (`ExecStart=`), so what boots is
// what the files say: a fake agent that pins, writes its pid file, its own
// program ids and its health event (or the failure its tree asks for), a
// fake watchdog that logs its PROTECTED_PIDS registration. Every write of a
// stub outside the case directory or /tmp is refused (the configure mode
// names real system paths).

const SANDBOX_LIB: &str = r#"T=$NN_TEST_DIR
inside() { case "$1" in "$NN_TEST_SANDBOX"/*|/tmp/*) return 0 ;; esac; return 1; }
protected() {
    [ -d "$T/pins" ] && [ ! -e "$T/window" ] || return 1
    case "$1" in "$T"/bin/*|"$T"/units/*|"$T"/etc/*|"$T"/state/*|"$T"/dropins/*|"$T"/pins|"$T"/pins/*) return 0 ;; esac
    return 1
}
refuse() { echo "$1: cannot write '$2': Operation not permitted" >&2; exit 1; }
"#;

/// One install.sh host with two trees: `old` (installed first) and `new`.
struct Lab {
    case: PathBuf,
    root: PathBuf,
}

/// How a tree's fake agent or watchdog behaves at its start.
#[derive(Clone, Copy)]
struct Build {
    version: &'static str,
    agent_fail: &'static str,
    watchdog_fail: &'static str,
    reads_marker: bool,
    /// Lot 2.4a: its nn-admin knows the window per process tree
    /// (`installer-window`, `window-run`, `window-stop`), its agent gives
    /// no other window.
    tree_window: bool,
}

const OLD: Build = Build {
    version: "0.0.1",
    agent_fail: "none",
    watchdog_fail: "none",
    reads_marker: true,
    tree_window: false,
};
const NEW: Build = Build {
    version: "0.0.2",
    agent_fail: "none",
    watchdog_fail: "none",
    reads_marker: true,
    tree_window: false,
};

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for e in fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        let to = dst.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            fs::copy(e.path(), &to).unwrap();
        }
    }
}

fn append(path: &Path, line: &str) {
    let mut text = fs::read_to_string(path).unwrap();
    text.push_str(line);
    fs::write(path, text).unwrap();
}

/// mtime `secs` seconds ago.
fn age(p: &Path, secs: i64) {
    let at = jiff::Timestamp::now().as_second() - secs;
    let ok = Command::new("touch")
        .arg("-m")
        .arg("-d")
        .arg(format!("@{at}"))
        .arg(p)
        .status()
        .unwrap()
        .success();
    assert!(ok);
}

impl Lab {
    fn new(case: &str) -> Lab {
        let case = case_dir(&format!("lab-{case}"));
        let root = case.join("root");
        let stub = case.join("stub");
        for d in [
            "bin",
            "units",
            "dropins",
            "etc",
            "etc-systemd",
            "state",
            "run",
            "journal",
            "txn",
            "nonft",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::create_dir_all(case.join("tmp")).unwrap();
        fs::create_dir_all(&stub).unwrap();
        // lot 341: a supported host for the support check
        let host = root.join("host");
        fs::create_dir_all(host.join("systemd")).unwrap();
        fs::write(host.join("btf"), "BTF").unwrap();
        fs::write(host.join("lsm"), "lockdown,capability,bpf\n").unwrap();
        fs::write(host.join("os-release"), "ID=debian\nVERSION_ID=\"13\"\n").unwrap();
        write_exec(
            &stub.join("uname"),
            r#"case "${1:-}" in -m) echo x86_64 ;; -r) echo 6.12.0-test ;; *) echo Linux ;; esac"#,
        );
        write_exec(&stub.join("mountpoint"), "exit 0");
        for u in ["northnarrow-agent", "northnarrow-watchdog"] {
            fs::create_dir_all(root.join("cg").join(u)).unwrap();
            fs::write(root.join("cg").join(u).join("cgroup.procs"), "").unwrap();
            fs::write(root.join(format!("state.{u}")), "inactive\n").unwrap();
        }
        fs::write(root.join("key-role"), "trusted-installer\n").unwrap();
        let lib = SANDBOX_LIB;
        write_exec(
            &stub.join("systemctl"),
            &format!(
                r#"{lib}
echo "systemctl $*" >> "$T/calls"
cmd=$1; shift
q=; if [ "${{1:-}}" = --quiet ]; then q=1; shift; fi
case "$cmd" in
    is-active)
        u=${{1%.service}}; st=$(cat "$T/state.$u" 2>/dev/null || echo inactive)
        [ -n "$q" ] || echo "$st"
        [ "$st" = active ] ;;
    is-enabled)
        # the marker's content is the state (the review of #497, D5:
        # `enable --runtime` is "enabled-runtime", exit 0 as systemd's)
        if [ -e "$T/enabled.${{1%.service}}" ]; then
            st=$(cat "$T/enabled.${{1%.service}}"); [ -n "$st" ] || st=enabled
            [ -n "$q" ] || echo "$st"
        else [ -n "$q" ] || echo disabled; exit 1; fi ;;
    get-default) echo multi-user.target ;;
    list-dependencies)
        echo multi-user.target
        for u in northnarrow-agent northnarrow-watchdog; do
            [ -e "$T/enabled.$u" ] && [ ! -e "$T/unwanted.$u" ] && echo "  $u.service"
        done
        exit 0 ;;
    enable)
        st=enabled; now=
        for a; do [ "$a" = --runtime ] && st=enabled-runtime; [ "$a" = --now ] && now=1; done
        for a; do case "$a" in --*) ;; *) echo "$st" > "$T/enabled.${{a%.service}}"
            # the unit's [Install] link (the fix round of #658: leased by its path)
            mkdir -p "$T/links/multi-user.target.wants"
            ln -sfn "/units/${{a%.service}}.service" "$T/links/multi-user.target.wants/${{a%.service}}.service" ;; esac; done
        # lot 341: `enable --now` starts the units too, as systemd's
        if [ -n "$now" ]; then
            for a; do case "$a" in --*) ;; *) "$0" start "$a" || exit 1 ;; esac; done
        fi ;;
    disable) for a; do /bin/rm -f "$T/enabled.${{a%.service}}" "$T/links/multi-user.target.wants/${{a%.service}}.service"; done ;;
    # the restart loop's gated start after the stop's wait: its check runs in the cgroup until the next sleep
    reset-failed) [ ! -e "$T/gated-blip" ] || [ ! -d "$T/run/upgrade-rollback.lock" ] || echo 4243 > "$T/cg/${{1%.service}}/cgroup.procs" ;;
    start)
        u=${{1%.service}}
        [ "$(cat "$T/state.$u" 2>/dev/null)" = active ] && exit 0
        exe=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$T/units/$u.service" 2>/dev/null)
        pid=$(( $(cat "$T/nextpid" 2>/dev/null || echo 1000) + 1 )); echo "$pid" > "$T/nextpid"
        # the unit's gate (ExecStartPre=+/usr/bin/test ! -e <the rollback's lock>)
        gated=
        if grep -qx 'ExecStartPre=+/usr/bin/test ! -e /run/northnarrow/upgrade-rollback.lock' "$T/units/$u.service" 2>/dev/null \
            && [ -e "$T/run/upgrade-rollback.lock" ]; then gated=1; echo "start gated $u" >> "$T/calls"; fi
        if [ -z "$gated" ] && [ -n "$exe" ] && "$exe" __nn_test_boot "$pid"; then
            echo active > "$T/state.$u"; echo "$pid" > "$T/cg/$u/cgroup.procs"; echo "$pid" > "$T/mainpid.$u"
            echo "started $u $("$exe" --version)" >> "$T/calls"
            if [ "$u" = northnarrow-watchdog ]; then /bin/rm -f "$T/watchdog-looping"; fi
        else
            echo failed > "$T/state.$u"; : > "$T/cg/$u/cgroup.procs"; echo 0 > "$T/mainpid.$u"
            echo "start failed $u" >> "$T/calls"
            # the fourth re-check of #685 (its lab): when the case asks, a
            # watchdog whose start failed restarts forever (Restart=always),
            # each start pulling the agent's (Wants=: see bpftool)
            if [ "$u" = northnarrow-watchdog ] && [ -e "$T/restart-loop" ]; then : > "$T/watchdog-looping"; fi
            exit 1
        fi ;;
    kill)
        u=${{2%.service}}
        # PID 1 relays root's signal only inside the window (EBPF-001) — a
        # host-wide one: a window per process tree lifts nothing for PID 1
        if [ -d "$T/pins" ] && {{ [ ! -e "$T/window" ] || [ -e "$T/tree-window" ]; }}; then exit 1; fi
        echo inactive > "$T/state.$u"; : > "$T/cg/$u/cgroup.procs"; echo 0 > "$T/mainpid.$u"
        if [ "$u" = northnarrow-agent ]; then /bin/rm -f "$T/sock-up"; fi ;;
    show)
        u=${{4%.service}}
        case "$2" in
            ControlGroup) echo "/../../..$T/cg/$u" ;;
            MainPID) cat "$T/mainpid.$u" 2>/dev/null || echo 0 ;;
            # the fix round of #658: PID 1's view of an enabled unit
            WantedBy) [ -e "$T/enabled.$u" ] && echo multi-user.target ;;
            Names) echo "$u.service" ;;
        esac ;;
    daemon-reload)
        if [ -e "$T/fail-daemon-reload" ]; then /bin/rm -f "$T/fail-daemon-reload"; exit 1; fi
        if [ -d "$T/run/upgrade-rollback.lock" ]; then echo "reload gated" >> "$T/calls"; fi
        # a gate someone filled while it was held (its removal then fails)
        if [ -e "$T/fill-gate" ] && [ -d "$T/run/upgrade-rollback.lock" ]; then mkdir "$T/run/upgrade-rollback.lock/x"; /bin/rm -f "$T/fill-gate"; fi
        # lot 273d: a switch that loses the watchdog's enablement link
        if [ -e "$T/lose-enable" ]; then /bin/rm -f "$T/lose-enable" "$T/enabled.northnarrow-watchdog"; fi ;;
    *) exit 0 ;;
esac"#
            ),
        );
        write_exec(
            &stub.join("journalctl"),
            r#"u=; p=
for a; do
    case "$a" in
        _SYSTEMD_UNIT=*) u=${a#_SYSTEMD_UNIT=}; u=${u%.service} ;;
        _PID=*) p=${a#_PID=} ;;
    esac
done
cat "$NN_TEST_DIR/journal/$u.$p" 2>/dev/null
exit 0"#,
        );
        write_exec(
            &stub.join("bpftool"),
            r#"if [ "$2" = show ] && [ "${3:-}" = id ]; then
    # the watchdog's restart loop pulls the agent's start (its binary, if any)
    if [ -e "$NN_TEST_DIR/watchdog-looping" ]; then systemctl start northnarrow-agent.service >/dev/null 2>&1; fi
    if [ -e "$NN_TEST_DIR/progs-stuck" ]; then echo "$4: lsm  name x"; exit 0; fi
    echo "Error: get by id ($4): No such file or directory" >&2; exit 255
fi
exit 0"#,
        );
        write_exec(
            &stub.join("sleep"),
            r#"for f in "$NN_TEST_DIR"/cg/*/cgroup.procs; do [ "$(cat "$f")" != 4243 ] || : > "$f"; done"#,
        );
        write_exec(&stub.join("chown"), "exit 0");
        write_exec(&stub.join("chattr"), "exit 0");
        // Lab PR 223: the scanner's system account — never the host's
        // (review of #480, F11: the entries a real getent gives, the
        // account install.sh creates; `id`, login.defs and /proc the
        // case's own).
        write_exec(
            &stub.join("getent"),
            r#"[ -e "$NN_TEST_DIR/scan-user" ] || exit 2
case $1:${2:-} in
  passwd:northnarrow-scan|passwd:) echo "northnarrow-scan:x:990:990::/nonexistent:/usr/sbin/nologin" ;;
  shadow:northnarrow-scan) echo "northnarrow-scan:!:19000::::::" ;;
  *) exit 2 ;;
esac"#,
        );
        write_exec(
            &stub.join("id"),
            r#"[ "$1" = -G ] && [ "$2" = northnarrow-scan ] && [ -e "$NN_TEST_DIR/scan-user" ] && echo 990"#,
        );
        fs::write(case.join("login.defs"), "UID_MIN 1000\nGID_MIN 1000\n").unwrap();
        fs::create_dir_all(case.join("proc")).unwrap();
        write_exec(
            &stub.join("useradd"),
            r#"echo "useradd $*" >> "$NN_TEST_DIR/calls"; : > "$NN_TEST_DIR/scan-user""#,
        );
        write_exec(
            &stub.join("logger"),
            r#"echo "$*" >> "$NN_TEST_DIR/logged""#,
        );
        // no attestation verifier unless a case installs one
        write_exec(&stub.join("gh"), "exit 1");
        write_exec(&stub.join("cosign"), "exit 1");
        write_exec(
            &stub.join("install"),
            &format!(
                r#"{lib}
args=''; dir=0; last=''
while [ $# -gt 0 ]; do
    case $1 in
        -o|-g) shift 2 ;;
        -d) dir=1; args="$args '$1'"; shift ;;
        *) args="$args '$1'"; last=$1; shift ;;
    esac
done
if [ "$dir" = 0 ]; then
    inside "$last" || refuse install "$last"
    protected "$last" && refuse install "$last"
    if [ -e "$T/fail-install" ] && case "$last" in *"$(cat "$T/fail-install")") true ;; *) false ;; esac; then
        /bin/rm -f "$T/fail-install"; refuse install "$last"
    fi
fi
eval "exec /usr/bin/install $args""#
            ),
        );
        write_exec(
            &stub.join("mv"),
            &format!(
                r#"{lib}
for a; do last=$a; done
for a; do
    case "$a" in -*) continue ;; esac
    inside "$a" || refuse mv "$a"
    protected "$a" && refuse mv "$a"
done
if [ -e "$T/fail-mv" ] && case "$last" in *"$(cat "$T/fail-mv")") true ;; *) false ;; esac; then
    /bin/rm -f "$T/fail-mv"; refuse mv "$last"
fi
exec /bin/mv "$@""#
            ),
        );
        write_exec(
            &stub.join("cp"),
            &format!(
                r#"{lib}
for a; do last=$a; done
inside "$last" || refuse cp "$last"
protected "$last" && refuse cp "$last"
exec /bin/cp "$@""#
            ),
        );
        write_exec(
            &stub.join("rm"),
            &format!(
                r#"{lib}
for a; do
    case "$a" in -*) continue ;; esac
    inside "$a" || refuse rm "$a"
    protected "$a" && refuse rm "$a"
done
exec /bin/rm "$@""#
            ),
        );
        let lab = Lab { case, root };
        lab.tree("old", OLD, false);
        lab.tree("new", NEW, true);
        lab
    }

    /// A source tree: the repository's units and configs (`tweak`: a new
    /// release's — a unit, the journald config, a shipped list and a bait
    /// changed), fake binaries, an eBPF object older than the agent.
    fn tree(&self, name: &str, b: Build, tweak: bool) -> PathBuf {
        let tree = self.case.join(name);
        let _ = fs::remove_dir_all(&tree);
        fs::create_dir_all(tree.join("deploy")).unwrap();
        copy_dir(
            &repo_root().join("deploy/systemd"),
            &tree.join("deploy/systemd"),
        );
        copy_dir(&repo_root().join("configs"), &tree.join("configs"));
        if tweak {
            append(
                &tree.join("deploy/systemd/northnarrow-agent.service"),
                "# lab PR 220 test: a newer release\n",
            );
            append(
                &tree.join("deploy/systemd/journald@northnarrow.conf"),
                "# lab PR 220 test: a newer release\n",
            );
            append(&tree.join("configs/fim-paths.v1"), "/etc/nn-test-newer\n");
            append(
                &tree.join("configs/honeypot-baits/kill_switch.conf"),
                "# newer wording\n",
            );
        }
        let ebpf = tree.join("agent-ebpf/target/bpfel-unknown-none/release");
        fs::create_dir_all(&ebpf).unwrap();
        fs::write(ebpf.join("northnarrow-agent-ebpf"), format!("ebpf {name}")).unwrap();
        fs::write(ebpf.join("northnarrow-agent-ebpf.buildhash"), "stamp").unwrap();
        age(&ebpf.join("northnarrow-agent-ebpf"), 3600);
        age(&ebpf.join("northnarrow-agent-ebpf.buildhash"), 3600);
        self.binaries(name, b);
        tree
    }

    fn binaries(&self, tree: &str, b: Build) {
        let rel = self.case.join(tree).join("target/release");
        fs::create_dir_all(&rel).unwrap();
        let (v, af, wf) = (b.version, b.agent_fail, b.watchdog_fail);
        let marker = u8::from(b.reads_marker);
        let tw = u8::from(b.tree_window);
        write_exec(
            &rel.join("northnarrow-agent"),
            &format!(
                r#"# fake northnarrow-agent {v}
FAIL={af}; READS_MARKER={marker}; TW={tw}
case "${{1:-}}" in
    --version) echo "$0" >> "$NN_TEST_DIR/agent-runs"; echo "northnarrow-agent {v}"; exit 0 ;;
    --own-dropins) echo "own-dropins ${{2:-}}" >> "$NN_TEST_DIR/own-dropins.calls"
        [ -s "$NN_TEST_DIR/own-dropins" ] && {{ cat "$NN_TEST_DIR/own-dropins"; exit 3; }}; exit 0 ;;
    __nn_test_boot) ;;
    *) exit 0 ;;
esac
T=$NN_TEST_DIR; pid=$2; j="$T/journal/northnarrow-agent.$pid"; ts=2026-10-20T10:00:00.123456Z
[ "$FAIL" = start ] && exit 1
mkdir -p "$T/pins/maps"; : > "$T/pins/maps/PROTECTED_PIDS"
# the fix round of #658: a release with the window per process tree pins its member map
/bin/rm -f "$T/pins/TREE_MEMBERS"; [ "$TW" = 1 ] && : > "$T/pins/TREE_MEMBERS"
/bin/rm -f "$T/window" "$T/tree-window"
[ "$FAIL" = start-pinned ] && exit 1
echo "$pid" > "$T/run/agent.pid"
echo 17 > "$T/run/bpf-own-ids"
[ -s "$T/etc/agent_id" ] || echo 00112233445566778899aabbccddeeff > "$T/etc/agent_id"
echo '{{"op":"agent_boot","extra":{{"version":"{v}"}}}}' >> "$T/etc/audit.log"
if [ "$READS_MARKER" = 1 ] && [ -e "$T/run/upgrade-rolled-back.json" ]; then
    echo "{{\"op\":\"upgrade_rolled_back\",\"extra\":$(cat "$T/run/upgrade-rolled-back.json")}}" >> "$T/etc/audit.log"
    /bin/rm -f "$T/run/upgrade-rolled-back.json"
fi
if [ "$FAIL" = tamper-backup ]; then
    for f in "$T"/txn/*/backup"$T"/bin/northnarrow-agent; do [ -e "$f" ] && echo tampered >> "$f"; done
fi
case "$FAIL" in
    health|tamper-backup) echo "$ts  INFO NorthNarrow agent starting..." >> "$j" ;;
    forged) echo "$ts  INFO VERDICT rule=R001 file=\"x anti-tamper: all LSM hooks attached deny_attached=18 deny_expected=18\"" >> "$j"
            echo "x anti-tamper: all LSM hooks attached deny_attached=18 deny_expected=18" >> "$j" ;;
    degraded) echo "$ts ERROR anti-tamper: DENY HOOK SHORTFALL — a protection is silently absent deny_attached=17 deny_expected=18 missing=[\"inode_rename\"] infra_failed=[] allow_degraded=true" >> "$j" ;;
    observe) echo "$ts  WARN anti-tamper: OBSERVE HOOK SHORTFALL — module-load telemetry absent (R018 blind) deny_attached=18 deny_expected=18 observe_failed=[\"kernel_module_request\"]" >> "$j" ;;
    *) echo "$ts  INFO anti-tamper: all LSM hooks attached deny_attached=18 deny_expected=18" >> "$j" ;;
esac
[ "$FAIL" = socket ] || : > "$T/sock-up"
exit 0"#
            ),
        );
        write_exec(
            &rel.join("northnarrow-watchdog"),
            &format!(
                r#"# fake northnarrow-watchdog {v}
FAIL={wf}
case "${{1:-}}" in
    --version) echo "northnarrow-watchdog {v}"; exit 0 ;;
    __nn_test_boot) ;;
    *) exit 0 ;;
esac
T=$NN_TEST_DIR; pid=$2
[ "$FAIL" = start ] && exit 1
[ "$FAIL" = noregister ] || echo "2026-10-20T10:00:01.000000Z  INFO watchdog: watchdog PID registered in PROTECTED_PIDS pid=$pid bpffs_root=$T/pins" >> "$T/journal/northnarrow-watchdog.$pid"
exit 0"#
            ),
        );
        // Lab PR 223: the exec quarantine's scanner, installed with the
        // binaries (the agent spawns it only with --exec-quarantine).
        write_exec(
            &rel.join("northnarrow-scan"),
            &format!(
                r#"# fake northnarrow-scan {v}
case "${{1:-}}" in
    --version) echo "northnarrow-scan {v}" ;;
esac
exit 0"#
            ),
        );
        write_exec(
            &rel.join("nn-admin"),
            &format!(
                r#"# fake nn-admin {v}
T=$NN_TEST_DIR; TW={tw}
# lot 2.4a: its commands (the window per process tree with TW=1)
if [ "${{1:-}}" = --help ]; then
    echo "Commands:"; echo "  trusted-installer-grant  Deprecated: the host-wide window"
    [ "$TW" = 1 ] && printf '  %s  x\n' window-run installer-window window-stop window-lease
    exit 0
fi
if [ "${{2:-}}" = --help ]; then
    case "$1" in
        trusted-installer-grant|status|init|policy) exit 0 ;;
        window-run|installer-window|window-stop|window-lease) [ "$TW" = 1 ] && exit 0; exit 2 ;;
        *) exit 2 ;;
    esac
fi
echo "nn-admin $1" >> "$T/calls"
case "${{1:-}}" in
    trusted-installer-grant) grep -q trusted-installer "$3" || exit 1; [ -e "$T/sock-up" ] || exit 1; : > "$T/window"
        echo "host-wide {v}" >> "$T/windows" ;;
    installer-window)
        [ "$TW" = 1 ] || exit 2
        # the fourth re-check of #685 (NEW-A): the new agent's refusals, as
        # many as $T/refuse-new says, with the words of $T/refuse-why
        if [ "{v}" = 0.0.2 ] && [ -s "$T/refuse-new" ] && [ "$(cat "$T/refuse-new")" -gt 0 ]; then
            echo $(( $(cat "$T/refuse-new") - 1 )) > "$T/refuse-new"; echo "nn-admin $1 refused" >> "$T/windows"
            echo "$1: the agent refused the window (ActionFailed), nothing armed: $(cat "$T/refuse-why")" >&2; exit 9
        fi
        grep -q trusted-installer "$3" && [ -e "$T/sock-up" ] || exit 9
        : > "$T/window"; : > "$T/tree-window"; echo "installer-window {v} $*" >> "$T/windows"
        echo NN_WINDOW_GENERATION=5 ;;
    window-run)
        # the command as its child, in a rebuilt environment (the test's own
        # plumbing and PATH kept); the window ends with it
        [ "$TW" = 1 ] || exit 2
        if [ "{v}" = 0.0.2 ] && [ -s "$T/refuse-new" ] && [ "$(cat "$T/refuse-new")" -gt 0 ]; then
            echo $(( $(cat "$T/refuse-new") - 1 )) > "$T/refuse-new"; echo "nn-admin $1 refused" >> "$T/windows"
            echo "$1: the agent refused the window (ActionFailed), nothing armed: $(cat "$T/refuse-why")" >&2; exit 9
        fi
        shift; k=
        while [ "$1" != -- ]; do [ "$1" = --key ] && k=$2; shift; done; shift
        grep -q trusted-installer "$k" && [ -e "$T/sock-up" ] || exit 9
        : > "$T/window"; : > "$T/tree-window"; echo "window-run {v} $1 $2 $3" >> "$T/windows"
        echo "$*" >> "$T/window-run.args"
        env -i PATH="$PATH" NN_TEST_DIR="$T" NN_TEST_SANDBOX="$NN_TEST_SANDBOX" TMPDIR="$TMPDIR" NN_WINDOW_GENERATION=7 "$@"
        rc=$?
        # the watchdog's restart loop pulls the agent's start as the command ends
        if [ -e "$T/watchdog-looping" ]; then systemctl start northnarrow-agent.service >/dev/null 2>&1; fi
        /bin/rm -f "$T/window" "$T/tree-window"
        exit $rc ;;
    window-stop)
        # a member's controlled stop: both roles stand down
        [ "$TW" = 1 ] || exit 2
        [ -e "$T/tree-window" ] && [ -n "${{NN_WINDOW_GENERATION:-}}" ] && [ -e "$T/sock-up" ] && [ ! -e "$T/stop-refused" ] || {{ echo "window-stop: refused" >&2; exit 9; }}
        echo "window-stop {v} $NN_WINDOW_GENERATION gate=$([ -d "$T/run/upgrade-rollback.lock" ] && echo y || echo n)" >> "$T/windows"
        for u in northnarrow-watchdog northnarrow-agent; do
            echo inactive > "$T/state.$u"; : > "$T/cg/$u/cgroup.procs"; echo 0 > "$T/mainpid.$u"
        done
        /bin/rm -f "$T/sock-up"
        # the watchdog's restart loop pulls the agent's start once both stood down
        if [ -e "$T/watchdog-looping" ]; then systemctl start northnarrow-agent.service >/dev/null 2>&1; fi ;;
    status) [ -e "$T/sock-up" ] || exit 1; echo '{{"posture":"Normal"}}' ;;
    init) echo private > "$3"; echo "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" >> "$5" ;;
    policy) [ "$2" = set ] && [ -e "$T/sock-up" ] && [ ! -e "$T/policy-refuse" ] || exit 1; cp "$4" "$T/policy-set"; echo "$6" > "$T/policy-key" ;;
esac
exit 0"#
            ),
        );
    }

    fn env(&self, cmd: &mut Command) {
        let r = &self.root;
        let path = format!(
            "{}:{}",
            self.case.join("stub").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        cmd.env("PATH", path)
            .env("NN_TEST_DIR", r)
            .env("NN_TEST_SANDBOX", &self.case)
            .env("TMPDIR", self.case.join("tmp"))
            .env("BIN_DIR", r.join("bin"))
            .env("UNIT_DIR", r.join("units"))
            .env("DROPIN_ROOT", r.join("dropins"))
            .env("ETC_DIR", r.join("etc"))
            .env("STATE_DIR", r.join("state"))
            .env("RUN_DIR", r.join("run"))
            // lot 276: the export's JSONL directory
            .env("EXPORT_DIR", r.join("log/export"))
            .env("BPFFS_ROOT", r.join("pins"))
            .env(
                "JOURNALD_NS_CONF",
                r.join("etc-systemd/journald@northnarrow.conf"),
            )
            .env("UPGRADE_TXN_ROOT", r.join("txn"))
            // lot 2.4a: the staged copy of the tree's agent, our units' links
            .env("STAGE_ROOT", self.case.join("tmp"))
            .env("ENABLE_LINK_ROOT", r.join("links"))
            .env("OWN_IDS_FILE", r.join("run/bpf-own-ids"))
            .env("ADMIN_SOCKET", r.join("run/admin.sock"))
            .env("PKG_RESTART_FILE", r.join("pkg-restart"))
            .env("NFT_DIRS", r.join("nonft"))
            .env("HOST_BTF", r.join("host/btf"))
            .env("HOST_LSM", r.join("host/lsm"))
            .env("HOST_SYSTEMD_DIR", r.join("host/systemd"))
            .env("HOST_OS_RELEASE", r.join("host/os-release"))
            .env("HOST_BPFFS", r.join("host"))
            .env("LOGIN_DEFS", self.case.join("login.defs"))
            .env("PROC_ROOT", self.case.join("proc"))
            .env("HEALTH_TIMEOUT", "2")
            .env("LSM_DRAIN_TIMEOUT", "2")
            .env("ADMIN_SOCKET_WAIT", "1")
            // lot 341 (the review of #550, F2): the tracing tools a host has
            .env("BPF_TOOL_PATH", r.join("tools"))
            .env("BCC_TOOL_GLOBS", format!("{}/bcc/*-bpfcc", r.display()));
    }

    /// install.sh from tree `tree` (the `require_root` call left out), the
    /// units left stopped on a fresh install (`--no-enable`: these cases
    /// start and enable them themselves, as the operator did before lot
    /// 341).
    fn install(&self, tree: &str, args: &[&str]) -> Run {
        let mut all = args.to_vec();
        all.push("--no-enable");
        self.install_as(tree, &all)
    }

    /// install.sh from tree `tree` with `args` alone (lot 341: a fresh
    /// install then starts and enables the units).
    fn install_as(&self, tree: &str, args: &[&str]) -> Run {
        let text = read("deploy/install.sh");
        assert_eq!(text.matches("\nrequire_root\n").count(), 1);
        let script = text.replace("\nrequire_root\n", "\n");
        let t = self.case.join(tree);
        let mut cmd = script_command(&self.case, &script);
        cmd.args(args)
            .args([
                "--without-nftables",
                "--admin-key-out",
                self.root.join("admin.key").to_str().unwrap(),
            ])
            .env("REPO_ROOT", &t)
            .env("TARGET_DIR", t.join("target/release"));
        self.env(&mut cmd);
        self.finish(cmd)
    }

    fn finish(&self, mut cmd: Command) -> Run {
        let _ = fs::remove_file(self.root.join("calls"));
        let out = cmd.output().expect("bash runs");
        Run {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            calls: fs::read_to_string(self.root.join("calls"))
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect(),
        }
    }

    fn systemctl(&self, args: &[&str]) -> bool {
        let mut cmd = Command::new(self.case.join("stub/systemctl"));
        cmd.args(args);
        self.env(&mut cmd);
        cmd.status().unwrap().success()
    }

    /// The old release installed fresh, enabled and running.
    fn install_old(&self) {
        let r = self.install("old", &["--source-tree"]);
        assert_eq!(r.status, 0, "fresh install: {r:#?}");
        assert!(self.systemctl(&[
            "enable",
            "northnarrow-agent.service",
            "northnarrow-watchdog.service"
        ]));
        assert!(self.systemctl(&["start", "northnarrow-agent.service"]));
        assert!(self.systemctl(&["start", "northnarrow-watchdog.service"]));
        assert!(
            self.root.join("pins").is_dir(),
            "the old agent pinned its hooks"
        );
    }

    fn key(&self) -> String {
        self.root.join("key-role").display().to_string()
    }

    fn upgrade(&self) -> Run {
        let key = self.key();
        self.install("new", &["--source-tree", "--upgrade", "--grant-key", &key])
    }

    fn state(&self, unit: &str) -> String {
        fs::read_to_string(self.root.join(format!("state.{unit}")))
            .unwrap()
            .trim()
            .to_string()
    }

    fn logged(&self) -> String {
        fs::read_to_string(self.root.join("logged")).unwrap_or_default()
    }

    fn audit_rows(&self, op: &str) -> Vec<serde_json::Value> {
        fs::read_to_string(self.root.join("etc/audit.log"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v["op"] == op)
            .collect()
    }

    fn txn_entries(&self) -> Vec<PathBuf> {
        fs::read_dir(self.root.join("txn"))
            .map(|d| d.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default()
    }

    /// Every file an install writes or the agent's hooks protect, with its
    /// bytes, mode and mtime — what the new agent appends (the audit
    /// chain) and writes at boot (its pid file, its program ids) left out.
    fn snapshot(&self) -> std::collections::BTreeMap<String, (Vec<u8>, u32, i64)> {
        use std::os::unix::fs::MetadataExt;
        fn walk(
            base: &Path,
            dir: &Path,
            out: &mut std::collections::BTreeMap<String, (Vec<u8>, u32, i64)>,
        ) {
            let Ok(rd) = fs::read_dir(dir) else { return };
            for e in rd {
                let e = e.unwrap();
                let p = e.path();
                let rel = p.strip_prefix(base).unwrap().display().to_string();
                if e.file_type().unwrap().is_dir() {
                    out.insert(format!("{rel}/"), (Vec::new(), 0, 0));
                    walk(base, &p, out);
                } else if !["etc/audit.log", "run/agent.pid", "run/bpf-own-ids"]
                    .contains(&rel.as_str())
                {
                    let m = fs::symlink_metadata(&p).unwrap();
                    out.insert(rel, (fs::read(&p).unwrap(), m.mode(), m.mtime()));
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        for d in [
            "bin",
            "units",
            "dropins",
            "etc",
            "state",
            "run",
            "etc-systemd",
        ] {
            walk(&self.root, &self.root.join(d), &mut out);
        }
        out
    }
}

/// The paths whose bytes, mode or mtime differ, and the ones only one side has.
fn snapshot_diff(
    a: &std::collections::BTreeMap<String, (Vec<u8>, u32, i64)>,
    b: &std::collections::BTreeMap<String, (Vec<u8>, u32, i64)>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in a {
        match b.get(k) {
            None => out.push(format!("gone: {k}")),
            Some(w) if w.0 != v.0 => out.push(format!("bytes differ: {k}")),
            Some(w) if w.1 != v.1 => out.push(format!("mode {:o} -> {:o}: {k}", v.1, w.1)),
            Some(w) if w.2 != v.2 => out.push(format!("mtime differs: {k}")),
            Some(_) => {}
        }
    }
    for k in b.keys() {
        if !a.contains_key(k) {
            out.push(format!("new: {k}"));
        }
    }
    out
}

/// The re-check 2 of #689 (M12, M13): the last `daemon-reload` the stub saw
/// ran with the rollback's gate still there — the restored units loaded
/// before anything may start them.
fn last_reload_gated(calls: &str) -> bool {
    let l: Vec<&str> = calls.lines().collect();
    l.iter()
        .rposition(|c| *c == "systemctl daemon-reload")
        .is_some_and(|i| l.get(i + 1) == Some(&"reload gated"))
}

/// The versions the stub started, in order (`started <unit> <version line>`).
fn started(r: &Run, unit: &str) -> Vec<String> {
    let prefix = format!("started {unit} ");
    r.calls
        .iter()
        .filter_map(|c| c.strip_prefix(&prefix).map(str::to_string))
        .collect()
}

/// Lot 273d: running is not enough — an upgrade whose switch lost a unit's
/// enablement fails its health check (the next boot would start no agent)
/// and is rolled back: the old release back, both units enabled again.
#[test]
fn an_upgrade_that_leaves_a_unit_not_enabled_is_rolled_back() {
    let lab = Lab::new("enable-rollback");
    lab.install_old();
    lab.binaries("new", NEW);
    fs::write(lab.root.join("lose-enable"), "").unwrap();
    let r = lab.upgrade();
    assert_ne!(r.status, 0, "{r:#?}");
    assert!(
        r.stderr.contains(
            "health check FAILED: northnarrow-watchdog.service is disabled (systemctl is-enabled) — the next boot would start no agent"
        ),
        "{r:#?}"
    );
    assert!(!r.stdout.contains("UPGRADE complete"), "{r:#?}");
    assert_eq!(
        fs::read(lab.root.join("bin/northnarrow-agent")).unwrap(),
        fs::read(lab.case.join("old/target/release/northnarrow-agent")).unwrap(),
        "the old release restored"
    );
    for u in ["northnarrow-agent", "northnarrow-watchdog"] {
        // the review of #497 (D5, M9): enabled for every boot, not the
        // runtime only
        assert_eq!(
            fs::read_to_string(lab.root.join(format!("enabled.{u}")))
                .unwrap_or_default()
                .trim(),
            "enabled",
            "{u} enabled again: {r:#?}"
        );
    }
    let rows = lab.audit_rows("upgrade_rolled_back");
    assert_eq!(rows.len(), 1, "{r:#?}");
    assert_eq!(rows[0]["extra"]["stage"], "health_check");
}

/// The review of #497 (D5, M7): the rollback enables again only what was
/// enabled before the run — a unit the operator disabled stays disabled.
/// (Units not running: no preflight, the switch fails and is rolled back.)
#[test]
fn a_rollback_leaves_a_unit_the_operator_disabled_disabled() {
    let lab = Lab::new("enable-operator");
    lab.install_old();
    for u in ["northnarrow-agent", "northnarrow-watchdog"] {
        fs::write(lab.root.join(format!("state.{u}")), "inactive\n").unwrap();
        fs::write(lab.root.join("cg").join(u).join("cgroup.procs"), "").unwrap();
    }
    let _ = fs::remove_dir_all(lab.root.join("pins"));
    assert!(lab.systemctl(&["disable", "northnarrow-watchdog.service"]));
    lab.binaries("new", NEW);
    fs::write(lab.root.join("fail-daemon-reload"), "").unwrap();
    let r = lab.install("new", &["--source-tree"]);
    assert_ne!(r.status, 0, "{r:#?}");
    assert!(
        r.stderr.contains("UPGRADE FAILED") || r.stderr.contains("rolling back"),
        "{r:#?}"
    );
    assert_eq!(
        fs::read_to_string(lab.root.join("enabled.northnarrow-agent"))
            .unwrap_or_default()
            .trim(),
        "enabled",
        "{r:#?}"
    );
    assert!(
        !lab.root.join("enabled.northnarrow-watchdog").exists(),
        "the operator's disable kept: {r:#?}"
    );
}

/// Lab PR 220 (P0 C-45 / G-07 / TD-09): the new agent starts but never logs
/// that its hooks attached. The upgrade does not end there: the new units
/// are stopped through the new agent's own window, every file the upgrade
/// touched is back byte for byte (mode and mtime too) and nothing it
/// created is left, the previous agent and watchdog run again and pass the
/// same health check, and the previous agent signs `upgrade_rolled_back`
/// with what failed. Exit 3, the reason on stderr and in the system log.
#[test]
fn an_upgrade_that_fails_its_health_check_is_rolled_back_byte_for_byte() {
    let lab = Lab::new("health-rollback");
    lab.install_old();
    let before = lab.snapshot();
    assert!(
        before.contains_key("bin/northnarrow-agent"),
        "{:?}",
        before.keys()
    );
    lab.binaries(
        "new",
        Build {
            agent_fail: "health",
            ..NEW
        },
    );
    let r = lab.upgrade();
    assert_eq!(r.status, 3, "{r:#?}");
    let diff = snapshot_diff(&before, &lab.snapshot());
    assert!(
        diff.is_empty(),
        "not restored byte for byte: {diff:#?}\n{r:#?}"
    );
    assert_eq!(
        started(&r, "northnarrow-agent"),
        ["northnarrow-agent 0.0.2", "northnarrow-agent 0.0.1"],
        "{r:#?}"
    );
    assert_eq!(
        started(&r, "northnarrow-watchdog"),
        ["northnarrow-watchdog 0.0.2", "northnarrow-watchdog 0.0.1"]
    );
    assert_eq!(
        r.called(GRANT),
        2,
        "the old agent's window, then the new one's: {r:#?}"
    );
    assert_eq!(lab.state("northnarrow-agent"), "active");
    assert_eq!(lab.state("northnarrow-watchdog"), "active");
    let rows = lab.audit_rows("upgrade_rolled_back");
    assert_eq!(rows.len(), 1, "{r:#?}");
    let e = &rows[0]["extra"];
    assert_eq!(e["stage"], "health_check");
    assert_eq!(e["failed_version"], "northnarrow-agent 0.0.2");
    assert_eq!(e["restored_version"], "northnarrow-agent 0.0.1");
    assert!(
        e["reason"]
            .as_str()
            .unwrap()
            .contains("logged no 'anti-tamper: all LSM hooks attached'"),
        "{e}"
    );
    assert!(!lab.root.join("run/upgrade-rolled-back.json").exists());
    for want in [
        "UPGRADE FAILED — health_check",
        "UPGRADE ROLLED BACK",
        "running again: northnarrow-agent 0.0.1",
        "signed record: upgrade_rolled_back",
    ] {
        assert!(r.stderr.contains(want), "{want}: {r:#?}");
    }
    let logged = lab.logged();
    assert!(
        logged.contains("-p auth.err -t northnarrow-install -- upgrade northnarrow-agent 0.0.1 -> northnarrow-agent 0.0.2 failed"),
        "{logged}"
    );
    assert!(lab.txn_entries().is_empty(), "{:?}", lab.txn_entries());
}

/// A failure at each stage after the stop rolls back: the previous BPF
/// programs not unloading (stop), the watchdog unit's rename failing after
/// the binaries and the agent unit were switched — the finding's own case —
/// and a failing `daemon-reload` (switch), a new agent or watchdog that does
/// not start (reported at `health_check`: the start step does not check
/// what it started), and health checks that do not pass: a deny-hook
/// shortfall, a forged health line in another event… each ends with the
/// previous files byte for byte, the previous units healthy, exit 3 and the
/// stage in the signed record. (A new agent that runs without answering on
/// its socket keeps its window shut: that is the exit-4 path, not covered
/// here; the fake agent's `socket` mode is not exercised yet.)
#[test]
fn a_failure_at_each_stage_is_rolled_back() {
    type Arm = fn(&Lab);
    let cases: [(&str, &str, Build, Arm); 7] = [
        ("stop", "stop", NEW, |l| {
            fs::write(l.root.join("progs-stuck"), "").unwrap()
        }),
        ("switch-unit", "switch", NEW, |l| {
            fs::write(l.root.join("fail-mv"), "units/northnarrow-watchdog.service").unwrap()
        }),
        ("switch-reload", "switch", NEW, |l| {
            fs::write(l.root.join("fail-daemon-reload"), "").unwrap()
        }),
        (
            "agent-start",
            "health_check",
            Build {
                agent_fail: "start",
                ..NEW
            },
            |_| {},
        ),
        (
            "watchdog-start",
            "health_check",
            Build {
                watchdog_fail: "start",
                ..NEW
            },
            |_| {},
        ),
        (
            "deny-shortfall",
            "health_check",
            Build {
                agent_fail: "degraded",
                ..NEW
            },
            |_| {},
        ),
        (
            "forged-line",
            "health_check",
            Build {
                agent_fail: "forged",
                ..NEW
            },
            |_| {},
        ),
    ];
    for (case, stage, build, arm) in cases {
        let lab = Lab::new(&format!("stage-{case}"));
        lab.install_old();
        let before = lab.snapshot();
        lab.binaries("new", build);
        arm(&lab);
        if case == "stop" {
            // the drain fails with the old units stopped; the next start
            // must not find the programs stuck
            let r = lab.upgrade();
            assert_eq!(r.status, 3, "{case}: {r:#?}");
            assert!(r.stderr.contains("did not unload"), "{case}: {r:#?}");
        } else {
            let r = lab.upgrade();
            assert_eq!(r.status, 3, "{case}: {r:#?}");
            assert_eq!(
                started(&r, "northnarrow-agent").last().map(String::as_str),
                Some("northnarrow-agent 0.0.1"),
                "{case}: {r:#?}"
            );
            // the unit that did not start is named, whatever else is not
            // active beside it (lab, 21/10: a watchdog left "activating" by
            // its agent was named alone)
            if case == "agent-start" {
                assert!(
                    r.stderr.contains("health check FAILED: ")
                        && r.stderr.contains("northnarrow-agent.service is "),
                    "{case}: {r:#?}"
                );
            }
        }
        let diff = snapshot_diff(&before, &lab.snapshot());
        assert!(diff.is_empty(), "{case}: {diff:#?}");
        assert_eq!(lab.state("northnarrow-agent"), "active", "{case}");
        assert_eq!(lab.state("northnarrow-watchdog"), "active", "{case}");
        let rows = lab.audit_rows("upgrade_rolled_back");
        assert_eq!(rows.len(), 1, "{case}");
        assert_eq!(rows[0]["extra"]["stage"], stage, "{case}");
        assert!(lab.txn_entries().is_empty(), "{case}");
    }
    // what the health check said, for the shortfall and the forged line
    let lab = Lab::new("stage-reasons");
    lab.install_old();
    lab.binaries(
        "new",
        Build {
            agent_fail: "degraded",
            ..NEW
        },
    );
    let r = lab.upgrade();
    assert!(
        r.stderr
            .contains("17 of 18 deny hooks attached (DENY HOOK SHORTFALL)"),
        "{r:#?}"
    );
}

/// The new agent pins its hooks and dies (a refused boot), so nothing can
/// open its window: the files stay protected and the rollback cannot finish
/// on the spot. It says so (exit 4, auth.crit), and leaves rollback.sh;
/// after the reboot it asks for (no pin root, no unit running) that script
/// restores the previous files byte for byte, starts the previous units,
/// checks them, and the previous agent signs the record.
#[test]
fn a_rollback_the_new_hooks_block_is_finished_by_rollback_sh() {
    let lab = Lab::new("stuck");
    lab.install_old();
    let before = lab.snapshot();
    lab.binaries(
        "new",
        Build {
            agent_fail: "start-pinned",
            ..NEW
        },
    );
    let r = lab.upgrade();
    assert_eq!(r.status, 4, "{r:#?}");
    assert!(r.stderr.contains("ROLLBACK INCOMPLETE"), "{r:#?}");
    assert!(lab.logged().contains("-p auth.crit -t northnarrow-install"));
    let txn = lab.txn_entries();
    assert_eq!(txn.len(), 1, "{txn:?}");
    let script = txn[0].join("rollback.sh");
    assert!(r.stderr.contains(&script.display().to_string()), "{r:#?}");
    assert!(
        lab.root.join("pins").exists(),
        "the new agent's hooks are still pinned"
    );

    // the reboot: bpffs and every process gone
    fs::remove_dir_all(lab.root.join("pins")).unwrap();
    for u in ["northnarrow-agent", "northnarrow-watchdog"] {
        fs::write(lab.root.join(format!("state.{u}")), "inactive\n").unwrap();
        fs::write(lab.root.join("cg").join(u).join("cgroup.procs"), "").unwrap();
    }
    let text = fs::read_to_string(&script).unwrap();
    assert_eq!(text.matches("[[ $EUID != 0 ]]").count(), 1, "{text}");
    let mut cmd = resume_command(&script);
    lab.env(&mut cmd);
    let r2 = lab.finish(cmd);
    assert_eq!(r2.status, 0, "{r2:#?}");
    assert!(
        r2.stdout.contains("rolled back to northnarrow-agent 0.0.1"),
        "{r2:#?}"
    );
    assert_eq!(
        started(&r2, "northnarrow-agent"),
        ["northnarrow-agent 0.0.1"],
        "{r2:#?}"
    );
    let diff = snapshot_diff(&before, &lab.snapshot());
    assert!(diff.is_empty(), "{diff:#?}");
    let rows = lab.audit_rows("upgrade_rolled_back");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["extra"]["stage"], "health_check");

    // run while a unit is up, it refuses and changes nothing
    let lab = Lab::new("stuck-refuse");
    lab.install_old();
    lab.binaries(
        "new",
        Build {
            agent_fail: "start-pinned",
            ..NEW
        },
    );
    assert_eq!(lab.upgrade().status, 4);
    let script = lab.txn_entries()[0].join("rollback.sh");
    let mut cmd = resume_command(&script);
    lab.env(&mut cmd);
    let r3 = lab.finish(cmd);
    assert_eq!(r3.status, 1, "{r3:#?}");
    assert!(r3.stderr.contains("reboot"), "{r3:#?}");
}

/// The copies are checked against the record taken at the backup before
/// anything is taken down: a copy changed during the run (here by the new
/// agent's start) is never put back as if it were the previous file — the
/// rollback stops at exit 4 and names it, the new version keeps running,
/// nothing placed, no gate left beside it.
#[test]
fn a_backup_changed_during_the_run_is_not_restored_silently() {
    let lab = Lab::new("tampered-backup");
    lab.install_old();
    lab.binaries(
        "new",
        Build {
            agent_fail: "tamper-backup",
            ..NEW
        },
    );
    let r = lab.upgrade();
    assert_eq!(r.status, 4, "{r:#?}");
    let agent = lab.root.join("bin/northnarrow-agent");
    assert!(
        r.stderr
            .contains(&format!("is not the file backed up as {}", agent.display())),
        "{r:#?}"
    );
    assert!(r.stderr.contains("nothing was taken down"), "{r:#?}");
    assert!(r.stderr.contains("ROLLBACK INCOMPLETE"), "{r:#?}");
    assert_eq!(lab.state("northnarrow-agent"), "active");
    assert_eq!(
        fs::read(&agent).unwrap(),
        fs::read(lab.case.join("new/target/release/northnarrow-agent")).unwrap()
    );
    assert!(!lab.root.join("run/upgrade-rollback.lock").exists());
}

/// A good upgrade: the new binaries and units switched, the new units pass
/// the health check, nothing of the transaction left, exit 0. An agent with
/// every deny hook but not every observe hook passes with a WARNING.
#[test]
fn a_healthy_upgrade_commits() {
    for (case, fail) in [("good", "none"), ("observe-shortfall", "observe")] {
        let lab = Lab::new(&format!("commit-{case}"));
        lab.install_old();
        lab.binaries(
            "new",
            Build {
                agent_fail: fail,
                ..NEW
            },
        );
        let r = lab.upgrade();
        assert_eq!(r.status, 0, "{case}: {r:#?}");
        assert!(
            r.stdout.contains("UPGRADE complete — health check passed"),
            "{case}: {r:#?}"
        );
        assert_eq!(
            fs::read(lab.root.join("bin/northnarrow-agent")).unwrap(),
            fs::read(lab.case.join("new/target/release/northnarrow-agent")).unwrap()
        );
        assert!(
            fs::read_to_string(lab.root.join("units/northnarrow-agent.service"))
                .unwrap()
                .contains("a newer release")
        );
        assert_eq!(
            started(&r, "northnarrow-agent"),
            ["northnarrow-agent 0.0.2"]
        );
        assert!(lab.txn_entries().is_empty(), "{case}");
        assert!(lab.audit_rows("upgrade_rolled_back").is_empty());
        let leftovers: Vec<String> = lab
            .snapshot()
            .keys()
            .filter(|k| k.ends_with(".nn-new") || k.ends_with(".nn-rollback"))
            .cloned()
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert_eq!(
            r.stderr.contains("not every observe hook"),
            fail == "observe",
            "{case}: {r:#?}"
        );
    }
}

/// The restored agent may predate the marker: nothing signs the rollback,
/// the report says so, and the marker does not wait for a later agent.
#[test]
fn an_agent_older_than_the_marker_is_reported_not_trusted() {
    let lab = Lab::new("old-agent-no-marker");
    lab.binaries(
        "old",
        Build {
            reads_marker: false,
            ..OLD
        },
    );
    lab.install_old();
    lab.binaries(
        "new",
        Build {
            agent_fail: "health",
            ..NEW
        },
    );
    let r = lab.upgrade();
    assert_eq!(r.status, 3, "{r:#?}");
    assert!(
        r.stderr
            .contains("signed record: none: the restored agent does not read"),
        "{r:#?}"
    );
    assert!(lab.audit_rows("upgrade_rolled_back").is_empty());
    assert!(!lab.root.join("run/upgrade-rolled-back.json").exists());
}

/// An upgrade over running units without --grant-key is refused before
/// anything is stopped or changed: a rollback needs the new agent's window.
#[test]
fn an_upgrade_without_a_key_changes_nothing() {
    let lab = Lab::new("no-key");
    lab.install_old();
    let before = lab.snapshot();
    let r = lab.install("new", &["--source-tree", "--upgrade"]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("--upgrade needs --grant-key"), "{r:#?}");
    assert!(snapshot_diff(&before, &lab.snapshot()).is_empty());
    assert_eq!(lab.state("northnarrow-agent"), "active");
    assert!(
        r.calls.iter().all(|c| !c.starts_with("systemctl kill")),
        "{r:#?}"
    );
    assert!(lab.txn_entries().is_empty());
}

// ── Lab PR 220: provenance verification blocks by default ───────────────

/// A release tree `name` next to its tarball and SHA256SUMS, made the way
/// mk-tarball.sh makes them, from the lab's `new` tree.
fn release(lab: &Lab, name: &str) -> PathBuf {
    release_signed(lab, name, None, None)
}

/// The same, with `in_tree` (when given) as the tree's release key, and
/// SHA256SUMS signed by `signer` (SHA256SUMS.asc next to it), the way the
/// release's tag job signs it.
fn release_signed(
    lab: &Lab,
    name: &str,
    in_tree: Option<&ThrowawayKey>,
    signer: Option<&ThrowawayKey>,
) -> PathBuf {
    let rel = lab.case.join("rel");
    let tree = rel.join(name);
    let _ = fs::remove_dir_all(&rel);
    fs::create_dir_all(&rel).unwrap();
    let ok = Command::new("cp")
        .arg("-a")
        .arg(lab.case.join("new"))
        .arg(&tree)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    if let Some(k) = in_tree {
        k.public(&tree.join(RELEASE_KEY_REL));
    }
    let sh = |script: &str| {
        let out = Command::new("bash")
            .arg("-c")
            .arg(script)
            .current_dir(&rel)
            .output()
            .unwrap();
        assert!(out.status.success(), "{script}: {out:?}");
    };
    sh(&format!(
        "cd {name} && find . -type f ! -name MANIFEST.sha256 -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > MANIFEST.sha256"
    ));
    sh(&format!(
        "tar -czf {name}.tar.gz {name} && sha256sum {name}.tar.gz > SHA256SUMS"
    ));
    if let Some(k) = signer {
        k.sign(&rel.join("SHA256SUMS"));
    }
    tree
}

impl Lab {
    /// install.sh from a release tree (absolute path), a fresh install.
    fn install_release(&self, tree: &Path, args: &[&str]) -> Run {
        self.install_release_pinned(tree, args, None)
    }

    /// The same, with `pin` (when given) in place of the release key's
    /// fingerprint install.sh pins: a throwaway key's, never the release
    /// key itself.
    fn install_release_pinned(&self, tree: &Path, args: &[&str], pin: Option<&str>) -> Run {
        let mut text = read("deploy/install.sh").replace("\nrequire_root\n", "\n");
        if let Some(fpr) = pin {
            let line = format!("\nRELEASE_KEY_FPR={}\n", release_key_fpr());
            assert!(text.contains(&line), "install.sh pins no release key");
            text = text.replace(&line, &format!("\nRELEASE_KEY_FPR={fpr}\n"));
        }
        let mut cmd = script_command(&self.case, &text);
        cmd.args(args)
            .args([
                "--without-nftables",
                "--admin-key-out",
                self.root.join("admin.key").to_str().unwrap(),
            ])
            .env("REPO_ROOT", tree)
            .env("TARGET_DIR", tree.join("target/release"));
        self.env(&mut cmd);
        self.finish(cmd)
    }

    fn manifest(&self) -> serde_json::Value {
        serde_json::from_str(
            &fs::read_to_string(self.root.join("etc/install-manifest.json")).unwrap(),
        )
        .unwrap()
    }

    fn installed(&self) -> bool {
        self.root.join("bin/northnarrow-agent").exists()
    }
}

const NAME: &str = "northnarrow-0.0.2-x86_64-linux";

/// Static review of `baf4c25` P0 C-45 / G-07: a release tree with its
/// tarball and an unsigned SHA256SUMS used to install as `checksums` when
/// no attestation verified. It is refused now, before anything is copied —
/// the reason on stderr — unless --allow-unverified, which is a WARNING on
/// stderr, a line in the system log (auth.warning) and `verify_override` in
/// the install manifest with the level reached and why the attestation
/// failed. The former --allow-manifest-only still accepts, recorded as
/// given; --require-attestation is the default, and contradicts the flag.
#[test]
fn an_unattested_release_is_refused_unless_allowed_and_the_flag_is_logged() {
    let lab = Lab::new("provenance");
    let tree = release(&lab, NAME);

    let r = lab.install_release(&tree, &[]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stdout.contains("tarball matches SHA256SUMS"), "{r:#?}");
    assert!(
        r.stderr.contains("REFUSED — the release's SLSA provenance attestation did not verify (no attestation verifier"),
        "{r:#?}"
    );
    assert!(r.stderr.contains("--allow-unverified"), "{r:#?}");
    assert!(!lab.installed(), "refused before anything is copied");
    assert!(!lab.logged().contains("auth.warning"), "{}", lab.logged());

    let r = lab.install_release(&tree, &["--allow-unverified"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(lab.installed());
    let m = lab.manifest();
    assert_eq!(m["provenance"], "checksums");
    assert_eq!(m["verify_override"], "--allow-unverified");
    assert_eq!(m["attestation"]["verified"], false);
    assert!(
        m["attestation"]["failure"]
            .as_str()
            .unwrap()
            .starts_with("no attestation verifier")
    );
    assert!(
        r.stderr.contains(
            "WARNING: --allow-unverified — the release's provenance attestation did not verify"
        ),
        "{r:#?}"
    );
    let logged = lab.logged();
    assert!(
        logged.contains("-p auth.warning -t northnarrow-install -- --allow-unverified — the release's provenance attestation did not verify (no attestation verifier"),
        "{logged}"
    );

    // the former name of the flag, recorded as given
    let lab = Lab::new("provenance-legacy");
    let tree = release(&lab, NAME);
    let r = lab.install_release(&tree, &["--allow-manifest-only"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(lab.manifest()["verify_override"], "--allow-manifest-only");

    // --require-attestation is the default and contradicts the opt-out
    let r = lab.install_release(&tree, &["--require-attestation", "--allow-unverified"]);
    assert_eq!(r.status, 2, "{r:#?}");

    // no tarball next to the tree: refused at `manifest`
    let lab = Lab::new("provenance-no-tarball");
    let tree = release(&lab, NAME);
    fs::remove_file(lab.case.join(format!("rel/{NAME}.tar.gz"))).unwrap();
    let r = lab.install_release(&tree, &[]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        r.stderr
            .contains("did not verify (no tarball next to the tree)"),
        "{r:#?}"
    );
    let r = lab.install_release(&tree, &["--allow-unverified"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(lab.manifest()["provenance"], "manifest");
}

/// gh verifies the tarball against the release-tag identity: `attested`,
/// no flag needed. A gh that fails is a refusal with what gh said. A tree
/// edited after extraction, with its MANIFEST.sha256 rewritten to match,
/// next to a genuine tarball, is refused whatever the flags: the tree must
/// be the tarball's.
#[test]
fn an_attested_release_installs_and_a_tree_not_from_its_tarball_does_not() {
    let lab = Lab::new("attested");
    let tree = release(&lab, NAME);
    write_exec(
        &lab.case.join("stub/gh"),
        r#"echo "gh $*" >> "$NN_TEST_DIR/gh-calls"
[ "$1 $2" = "attestation --help" ] && exit 0
[ -e "$NN_TEST_DIR/gh-refuses" ] && { echo "verification failed: no matching attestation for the tag identity"; exit 1; }
exit 0"#,
    );
    let r = lab.install_release(&tree, &[]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(lab.manifest()["provenance"], "attested");
    assert!(lab.manifest()["verify_override"].is_null());
    let gh = fs::read_to_string(lab.root.join("gh-calls")).unwrap();
    assert!(
        gh.contains("attestation verify")
            && gh.contains("--cert-identity-regex ^https://github\\.com/northnarrow/northnarrow-new/\\.github/workflows/release\\.yml@refs/tags/v")
            && gh.contains("--deny-self-hosted-runners"),
        "{gh}"
    );

    let lab = Lab::new("attest-refused");
    let tree = release(&lab, NAME);
    // the review of #658 (P3-6): an executable the script runs is written
    // by a child `install`, never by this multi-threaded process (ETXTBSY)
    let gh = fs::read_to_string(lab.case.join("../lab-attested/stub/gh")).unwrap();
    write_exec(
        &lab.case.join("stub/gh"),
        gh.strip_prefix("#!/bin/sh\n").unwrap_or(&gh),
    );
    fs::write(lab.root.join("gh-refuses"), "").unwrap();
    let r = lab.install_release(&tree, &[]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("gh attestation verify FAILED"), "{r:#?}");
    assert!(
        r.stderr
            .contains("no matching attestation for the tag identity"),
        "{r:#?}"
    );
    assert!(
        r.stderr
            .contains("did not verify (gh attestation verify failed)"),
        "{r:#?}"
    );
    assert!(!lab.installed());

    // edited after extraction, manifest rewritten: not the tarball's tree
    let lab = Lab::new("not-the-tarballs");
    let tree = release(&lab, NAME);
    append(&tree.join("configs/fim-paths.v1"), "/nn-test-edited\n");
    let out = Command::new("bash")
        .arg("-c")
        .arg("find . -type f ! -name MANIFEST.sha256 -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > MANIFEST.sha256")
        .current_dir(&tree)
        .output()
        .unwrap();
    assert!(out.status.success());
    for args in [&[][..], &["--allow-unverified"][..]] {
        let r = lab.install_release(&tree, args);
        assert_eq!(r.status, 1, "{args:?}: {r:#?}");
        assert!(r.stderr.contains("is not the one in"), "{r:#?}");
        assert!(!lab.installed());
    }
}

// ── Lot 354: SHA256SUMS.asc, the signed level ────────────────────────────

/// Where the tree carries its copy of the committed release key, and where
/// install.sh reads it.
const RELEASE_KEY_REL: &str = "deploy/release/RPM-GPG-KEY-northnarrow.asc";

/// The release key's fingerprint install.sh pins (`RELEASE_KEY_FPR=`).
fn release_key_fpr() -> String {
    let text = read("deploy/install.sh");
    let pins: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("RELEASE_KEY_FPR="))
        .collect();
    assert_eq!(pins.len(), 1, "install.sh pins one release key: {pins:?}");
    pins[0].to_string()
}

/// A throwaway OpenPGP signing key (ed25519) in a GNUPGHOME of its own,
/// under the system's temporary directory: gpg-agent's socket path must
/// stay short. The release key is never used, only read. The agent is
/// stopped and the home removed on drop.
struct ThrowawayKey {
    home: PathBuf,
    fpr: String,
}

impl ThrowawayKey {
    fn new(tag: &str) -> ThrowawayKey {
        let home = std::env::temp_dir().join(format!("nngpg-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        let mut k = ThrowawayKey {
            home,
            fpr: String::new(),
        };
        k.gpg(&[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            &format!("nn throwaway {tag} <throwaway@example.invalid>"),
            "ed25519",
            "sign",
            "never",
        ]);
        let colons = k.gpg(&["--with-colons", "--list-keys"]);
        k.fpr = colons
            .lines()
            .find(|l| l.starts_with("fpr:"))
            .and_then(|l| l.split(':').nth(9))
            .expect("the throwaway key's fingerprint")
            .to_string();
        assert_eq!(k.fpr.len(), 40, "{colons}");
        k
    }

    fn gpg(&self, args: &[&str]) -> String {
        let out = Command::new("gpg")
            .env("GNUPGHOME", &self.home)
            .args(args)
            .output()
            .expect("gpg runs");
        assert!(out.status.success(), "gpg {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    /// The armoured public key, written to `to`.
    fn public(&self, to: &Path) {
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::write(to, self.gpg(&["--armor", "--export", &self.fpr])).unwrap();
    }

    /// `file.asc`, a detached armoured signature of `file`.
    fn sign(&self, file: &Path) {
        let asc = format!("{}.asc", file.display());
        let f = file.to_str().unwrap();
        self.gpg(&[
            "--batch",
            "--yes",
            "--local-user",
            &self.fpr,
            "--armor",
            "--detach-sign",
            "--output",
            &asc,
            f,
        ]);
    }
}

impl Drop for ThrowawayKey {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .env("GNUPGHOME", &self.home)
            .args(["--kill", "gpg-agent"])
            .status();
        let _ = fs::remove_dir_all(&self.home);
    }
}

/// `sums_signature SUMS SIG KEY FPR WORK` from install.sh: its exit status
/// and the keyring it dearmoured.
fn sums_signature(case: &Path, sums: &Path, key: &Path, fpr: &str) -> (i32, Vec<u8>) {
    let work = case.join("work");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();
    let script = format!(
        "set -uo pipefail\n{}\nsums_signature \"$@\"\n",
        block("deploy/install.sh", "sums_signature")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(sums)
        .arg(format!("{}.asc", sums.display()))
        .arg(key)
        .arg(fpr)
        .arg(&work)
        .output()
        .expect("bash runs");
    (
        out.status.code().unwrap_or(-1),
        fs::read(work.join("key.gpg")).unwrap_or_default(),
    )
}

/// Lot 354 (the review of #562): install.sh takes SHA256SUMS.asc as proof
/// only when it is a good signature of SHA256SUMS by the key the tree
/// carries, and that key's primary fingerprint is the one install.sh pins.
/// A SHA256SUMS changed after signing, a signature by another key (also
/// when the tree carries that other key), a missing key, a file that is
/// not one armoured key and a garbage signature all fail; the key is
/// dearmoured byte for byte as `gpg --dearmor` does (checked on the
/// committed key, which is only read).
#[test]
fn sums_signature_accepts_only_the_pinned_key_s_good_signature() {
    let case = case_dir("sums-signature");
    let k1 = ThrowawayKey::new("sig1");
    let k2 = ThrowawayKey::new("sig2");
    let key1 = case.join("key1.asc");
    let key2 = case.join("key2.asc");
    k1.public(&key1);
    k2.public(&key2);
    let sums = case.join("SHA256SUMS");
    fs::write(&sums, format!("{}  {NAME}.tar.gz\n", "a".repeat(64))).unwrap();
    k1.sign(&sums);

    assert_eq!(sums_signature(&case, &sums, &key1, &k1.fpr).0, 0, "good");
    let lower = k1.fpr.to_lowercase();
    assert_eq!(sums_signature(&case, &sums, &key1, &lower).0, 0, "case");

    // the key that signed is not the pinned one, whatever the tree carries
    assert_eq!(sums_signature(&case, &sums, &key1, &k2.fpr).0, 1, "pin");
    k2.sign(&sums);
    assert_eq!(
        sums_signature(&case, &sums, &key1, &k1.fpr).0,
        1,
        "other key"
    );
    assert_eq!(
        sums_signature(&case, &sums, &key2, &k1.fpr).0,
        1,
        "the other key swapped in the tree"
    );
    assert_eq!(sums_signature(&case, &sums, &key2, &k2.fpr).0, 0);

    // SHA256SUMS changed after it was signed
    k1.sign(&sums);
    append(&sums, &format!("{}  extra\n", "b".repeat(64)));
    assert_eq!(sums_signature(&case, &sums, &key1, &k1.fpr).0, 1, "altered");
    k1.sign(&sums);
    assert_eq!(sums_signature(&case, &sums, &key1, &k1.fpr).0, 0);

    // a garbage signature
    let asc = case.join("SHA256SUMS.asc");
    let good = fs::read(&asc).unwrap();
    fs::write(
        &asc,
        "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n",
    )
    .unwrap();
    assert_eq!(sums_signature(&case, &sums, &key1, &k1.fpr).0, 1, "garbage");
    fs::write(&asc, good).unwrap();

    // no key, or a file that is not one armoured key
    let missing = case.join("none.asc");
    assert_eq!(
        sums_signature(&case, &sums, &missing, &k1.fpr).0,
        2,
        "missing"
    );
    let empty = case.join("empty.asc");
    fs::write(&empty, "").unwrap();
    assert_eq!(sums_signature(&case, &sums, &empty, &k1.fpr).0, 2, "empty");
    let two = case.join("two.asc");
    fs::write(
        &two,
        format!(
            "{}{}",
            fs::read_to_string(&key1).unwrap(),
            fs::read_to_string(&key2).unwrap()
        ),
    )
    .unwrap();
    assert_eq!(sums_signature(&case, &sums, &two, &k1.fpr).0, 2, "two keys");
    let text = case.join("text.asc");
    fs::write(&text, "not a key\n").unwrap();
    assert_eq!(sums_signature(&case, &sums, &text, &k1.fpr).0, 2, "text");

    // no gpgv: not checked (3), never taken for a good signature
    let empty_path = case.join("no-tools");
    fs::create_dir_all(&empty_path).unwrap();
    let out = Command::new("/bin/bash")
        .arg("-c")
        .arg(format!(
            "set -uo pipefail\n{}\nsums_signature \"$@\"\n",
            block("deploy/install.sh", "sums_signature")
        ))
        .arg("bash")
        .arg(&sums)
        .arg(case.join("SHA256SUMS.asc"))
        .arg(&key1)
        .arg(&k1.fpr)
        .arg(case.join("work"))
        .env("PATH", &empty_path)
        .output()
        .expect("bash runs");
    assert_eq!(out.status.code(), Some(3), "no gpgv: {out:?}");

    // the committed key, dearmoured as gpg does; its signature is not k1's
    let committed = repo_root().join(RELEASE_KEY_REL);
    let (rc, ring) = sums_signature(&case, &sums, &committed, &release_key_fpr());
    assert_eq!(rc, 1, "k1's signature is not the release key's");
    let gpg = Command::new("gpg")
        .env("GNUPGHOME", &k1.home)
        .arg("--dearmor")
        .stdin(fs::File::open(&committed).unwrap())
        .output()
        .expect("gpg runs");
    assert!(gpg.status.success(), "{gpg:?}");
    assert!(
        !ring.is_empty() && ring == gpg.stdout,
        "dearmoured as gpg does"
    );
}

/// Lot 354 (the review of #562, the coordinator's decision): a release
/// whose SHA256SUMS.asc is a good signature by the pinned key installs with
/// no flag on a host without an attestation verifier (Ubuntu 24.04's gh
/// 2.45), recorded as `signed-checksums`, nothing logged as an override. A
/// bad signature, a signature by another key, a release key missing from
/// the tree and a tarball that is not the one the signed SHA256SUMS lists
/// are refused whatever the flags, before anything is copied. A verifier
/// that runs and refuses is not overruled by the signature; one that
/// verifies still gives `attested`.
#[test]
fn a_release_signed_by_the_release_key_installs_and_a_bad_signature_never_does() {
    let k1 = ThrowawayKey::new("rel1");
    let k2 = ThrowawayKey::new("rel2");

    let lab = Lab::new("signed");
    let tree = release_signed(&lab, NAME, Some(&k1), Some(&k1));
    let r = lab.install_release_pinned(&tree, &[], Some(&k1.fpr));
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        r.stdout.contains(&format!(
            "SHA256SUMS.asc is a good signature by the release key {}",
            k1.fpr
        )),
        "{r:#?}"
    );
    assert!(
        r.stdout.contains("tarball matches the signed SHA256SUMS"),
        "{r:#?}"
    );
    let m = lab.manifest();
    assert_eq!(m["provenance"], "signed-checksums");
    assert!(m["verify_override"].is_null(), "{m}");
    assert_eq!(m["attestation"]["verified"], false);
    assert!(!lab.logged().contains("auth.warning"), "{}", lab.logged());
    // the same release with the release key's pin: k1 is not that key
    let lab = Lab::new("signed-other-pin");
    let tree = release_signed(&lab, NAME, Some(&k1), Some(&k1));
    let r = lab.install_release(&tree, &[]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("is not a good signature"), "{r:#?}");
    assert!(!lab.installed());

    // refused whatever the flags, nothing copied
    let refused = |lab: &Lab, tree: &Path, want: &str| {
        for args in [&[][..], &["--allow-unverified"][..]] {
            let r = lab.install_release_pinned(tree, args, Some(&k1.fpr));
            assert_eq!(r.status, 1, "{want} {args:?}: {r:#?}");
            assert!(r.stderr.contains(want), "{want} {args:?}: {r:#?}");
            assert!(!lab.installed(), "{want} {args:?}");
        }
    };
    // signed by another key
    let lab = Lab::new("signed-by-another");
    let tree = release_signed(&lab, NAME, Some(&k1), Some(&k2));
    refused(
        &lab,
        &tree,
        "is not a good signature of SHA256SUMS by the release key",
    );
    // SHA256SUMS changed after it was signed
    let lab = Lab::new("signed-altered");
    let tree = release_signed(&lab, NAME, Some(&k1), Some(&k1));
    append(
        &lab.case.join("rel/SHA256SUMS"),
        &format!("{}  extra\n", "0".repeat(64)),
    );
    refused(
        &lab,
        &tree,
        "is not a good signature of SHA256SUMS by the release key",
    );
    // a signature, and no release key in the tree
    let lab = Lab::new("signed-no-key");
    let tree = release_signed(&lab, NAME, None, Some(&k1));
    refused(&lab, &tree, "the release key is missing from");
    // a tarball that is not the one the signed SHA256SUMS lists (the same
    // tree packed again: other bytes, the same MANIFEST.sha256)
    let lab = Lab::new("signed-other-tarball");
    let tree = release_signed(&lab, NAME, Some(&k1), Some(&k1));
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!("tar --mtime=@1 -czf {NAME}.tar.gz {NAME}"))
        .current_dir(lab.case.join("rel"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    refused(&lab, &tree, "does not match SHA256SUMS");

    // a verifier that ran and refused is not overruled by the signature
    let lab = Lab::new("signed-gh-refuses");
    let tree = release_signed(&lab, NAME, Some(&k1), Some(&k1));
    write_exec(
        &lab.case.join("stub/gh"),
        r#"[ "$1 $2" = "attestation --help" ] && exit 0
echo "verification failed: no matching attestation for the tag identity"; exit 1"#,
    );
    let r = lab.install_release_pinned(&tree, &[], Some(&k1.fpr));
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        r.stderr.contains(
            "SHA256SUMS.asc verified, but a verifier that ran and refused is not overruled by it"
        ),
        "{r:#?}"
    );
    assert!(!lab.installed());
    let r = lab.install_release_pinned(&tree, &["--allow-unverified"], Some(&k1.fpr));
    assert_eq!(r.status, 0, "{r:#?}");
    let m = lab.manifest();
    assert_eq!(m["provenance"], "signed-checksums");
    assert_eq!(m["verify_override"], "--allow-unverified");
    assert_eq!(m["attestation"]["failure"], "gh attestation verify failed");

    // a verifier that verifies: attested, the signature checked as well
    let lab = Lab::new("signed-and-attested");
    let tree = release_signed(&lab, NAME, Some(&k1), Some(&k1));
    write_exec(&lab.case.join("stub/gh"), "exit 0");
    let r = lab.install_release_pinned(&tree, &[], Some(&k1.fpr));
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        r.stdout.contains("is a good signature by the release key"),
        "{r:#?}"
    );
    assert_eq!(lab.manifest()["provenance"], "attested");
}

/// Lot 354: the fingerprint install.sh pins is the committed release key's
/// (read with `gpg --show-keys`, the key untouched), the README and the
/// install guide publish it, and mk-tarball puts the key where install.sh
/// reads it.
#[test]
fn install_pins_the_committed_release_key() {
    let home = std::env::temp_dir().join(format!("nngpg-{}-show", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let out = Command::new("gpg")
        .env("GNUPGHOME", &home)
        .args(["--with-colons", "--show-keys"])
        .arg(repo_root().join(RELEASE_KEY_REL))
        .output()
        .expect("gpg runs");
    let _ = Command::new("gpgconf")
        .env("GNUPGHOME", &home)
        .args(["--kill", "all"])
        .status();
    let _ = fs::remove_dir_all(&home);
    assert!(out.status.success(), "{out:?}");
    let colons = String::from_utf8_lossy(&out.stdout);
    let fprs: Vec<&str> = colons
        .lines()
        .filter(|l| l.starts_with("fpr:"))
        .filter_map(|l| l.split(':').nth(9))
        .collect();
    assert_eq!(fprs.len(), 1, "one primary key, no subkey: {colons}");
    let pinned = release_key_fpr();
    assert_eq!(fprs[0], pinned, "install.sh pins another key");
    let spaced: String = pinned
        .as_bytes()
        .chunks(4)
        .enumerate()
        .map(|(i, c)| {
            let sep = match i {
                0 => "",
                5 => "  ",
                _ => " ",
            };
            format!("{sep}{}", std::str::from_utf8(c).unwrap())
        })
        .collect();
    for doc in ["README.md", "docs/operator/INSTALL_UPGRADE_UNINSTALL.md"] {
        assert!(read(doc).contains(&spaced), "{doc}: no `{spaced}`");
    }
    let mk = read("deploy/release/mk-tarball.sh");
    assert!(
        mk.contains(&format!(
            "cp -p {RELEASE_KEY_REL} \"$tree/deploy/release/\""
        )),
        "mk-tarball.sh does not ship the release key"
    );
    assert!(
        read("deploy/install.sh")
            .contains(&format!("RELEASE_KEY=\"$REPO_ROOT/{RELEASE_KEY_REL}\""))
    );
}

/// The lab's path: a build from source (no MANIFEST.sha256) installs with
/// --source-tree as before, or with --allow-unverified; refused with
/// neither. Either flag is logged and recorded.
#[test]
fn a_source_tree_installs_with_either_flag_and_the_flag_is_logged() {
    let lab = Lab::new("source-tree-refused");
    let r = lab.install("new", &[]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        r.stderr.contains("--source-tree or --allow-unverified"),
        "{r:#?}"
    );
    assert!(!lab.installed());
    for flag in ["--source-tree", "--allow-unverified"] {
        let lab = Lab::new(&format!("source-tree{flag}"));
        let r = lab.install("new", &[flag]);
        assert_eq!(r.status, 0, "{flag}: {r:#?}");
        let m = lab.manifest();
        assert_eq!(m["provenance"], "source-tree");
        assert_eq!(m["verify_override"], flag);
        assert!(
            lab.logged().contains(&format!(
                "-p auth.warning -t northnarrow-install -- {flag} — no MANIFEST.sha256"
            )),
            "{}",
            lab.logged()
        );
    }
    // the lab installs with --source-tree (deploy/lab/nn-lab.sh install;
    // lot 341: its flags in one variable, both of its profiles' sets)
    let lab_sh = read("deploy/lab/nn-lab.sh");
    assert!(lab_sh.contains("sudo ./deploy/install.sh $flags && sudo systemctl daemon-reload"));
    let sets: Vec<&str> = lab_sh
        .lines()
        .map(str::trim_start)
        .filter(|l| l.starts_with("flags=\"") || l.starts_with("local flags=\""))
        .collect();
    assert_eq!(sets.len(), 2, "{sets:?}");
    for l in sets {
        assert!(l.contains("flags=\"--source-tree"), "{l}");
    }
}

/// `install.sh --help` (no root needed) names the opt-out, the rollback's
/// exit codes and the key an upgrade needs.
#[test]
fn install_help_names_the_new_flags() {
    let out = Command::new("bash")
        .arg(repo_root().join("deploy/install.sh"))
        .arg("--help")
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    for want in [
        "--allow-unverified",
        "exit 3; 4 when",
        "required by --upgrade",
        "--require-attestation: the default",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
}

// ── Lab PR 220: the package hooks report an unhealthy upgrade ───────────

impl Lab {
    /// install.sh --package-configure (or --package-verify) on the new
    /// package's files, after the pre-unpack hook stopped `listed`.
    fn package(&self, args: &[&str]) -> Run {
        let text = read("deploy/install.sh").replace("\nrequire_root\n", "\n");
        let t = self.case.join("new");
        let mut cmd = script_command(&self.case, &text);
        cmd.args(args).env("REPO_ROOT", &t);
        self.env(&mut cmd);
        self.finish(cmd)
    }

    /// The new package unpacked over a stopped install: its binaries and
    /// units in place, the restart list naming both units.
    fn unpacked(&self) {
        let r = self.install("new", &["--source-tree"]);
        assert_eq!(r.status, 0, "{r:#?}");
        fs::write(
            self.root.join("pkg-restart"),
            "northnarrow-watchdog\nnorthnarrow-agent\n",
        )
        .unwrap();
    }
}

/// The short re-check of #497 (RB1): a package's configure step runs the
/// installed agent's drop-in check as a warning — each one named, the
/// remedy given, nothing moved, the hook not failed.
#[test]
fn the_package_configure_step_warns_of_the_drop_ins_the_agent_judges_harmful() {
    let lab = Lab::new("pkg-dropins");
    lab.unpacked();
    let d = "/etc/systemd/system/northnarrow-agent.service.d";
    fs::write(
        lab.root.join("own-dropins"),
        format!("would move {d}/60-env.conf: found by the installer's check, EnvironmentFile=/etc/default/nn lies outside /etc/northnarrow/\ncannot judge {d}/70-y.conf: unverifiable\n"),
    )
    .unwrap();
    let _ = fs::remove_file(lab.root.join("own-dropins.calls"));
    let r = lab.package(&["--package-configure"]);
    assert_eq!(r.status, 0, "the hook never fails on it: {r:#?}");
    for want in [
        "install.sh: WARNING: the drop-in directories of the agent's own units hold drop-ins",
        &format!(
            "install.sh:   {d}/60-env.conf: found by the installer's check, EnvironmentFile=/etc/default/nn"
        ),
        &format!("install.sh:   cannot judge {d}/70-y.conf: unverifiable"),
        "UPGRADE_NOTES_WAVE4.md section 9",
    ] {
        assert!(r.stderr.contains(want), "{want}: {r:#?}");
    }
    assert_eq!(
        fs::read_to_string(lab.root.join("own-dropins.calls")).unwrap(),
        "own-dropins check\n",
        "checked once, never asked to move"
    );
    assert!(r.stdout.contains("health check passed"), "{r:#?}");
}

/// External audit DEP-010 covered a failed operation; lab PR 220 covers the
/// one that "succeeds" with an agent that does not protect the host. The
/// configure step (deb postinst) checks the units it restarted: an
/// unhealthy one fails the hook — named on stderr and at auth.err, the
/// restart list kept for `dpkg --configure -a` — and a healthy one passes
/// and drops the list. The rpm defers the check to %posttrans
/// (--package-verify), after its whole transaction.
#[test]
fn the_package_configure_step_fails_on_an_unhealthy_upgrade() {
    let lab = Lab::new("pkg-unhealthy");
    lab.binaries(
        "new",
        Build {
            agent_fail: "health",
            ..NEW
        },
    );
    lab.unpacked();
    let r = lab.package(&["--package-configure"]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("did not pass its health check"), "{r:#?}");
    assert!(r.stderr.contains("§6.2"), "{r:#?}");
    assert!(
        lab.logged()
            .contains("-p auth.err -t northnarrow-pkg -- the upgraded NorthNarrow did not pass")
    );
    assert!(
        lab.root.join("pkg-restart").exists(),
        "kept for the next attempt"
    );

    let lab = Lab::new("pkg-healthy");
    lab.unpacked();
    let r = lab.package(&["--package-configure"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(r.stdout.contains("health check passed"), "{r:#?}");
    assert!(!lab.root.join("pkg-restart").exists());

    // (the re-check 2 of #689, N3-6) a rollback's gate found at the
    // configure step stays — it lifts none it did not take: the start is
    // refused, the hook fails
    let lab = Lab::new("pkg-gated");
    lab.unpacked();
    fs::create_dir_all(lab.root.join("run/upgrade-rollback.lock")).unwrap();
    let r = lab.package(&["--package-configure"]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        r.calls.iter().any(|c| c == "start gated northnarrow-agent"),
        "{r:#?}"
    );
    assert!(lab.root.join("run/upgrade-rollback.lock").is_dir());

    // rpm: %post defers, %posttrans checks
    for (case, build, status) in [
        (
            "rpm-unhealthy",
            Build {
                watchdog_fail: "noregister",
                ..NEW
            },
            1,
        ),
        ("rpm-healthy", NEW, 0),
    ] {
        let lab = Lab::new(case);
        lab.binaries("new", build);
        lab.unpacked();
        let r = lab.package(&["--package-configure", "--defer-health-check"]);
        assert_eq!(r.status, 0, "{case}: {r:#?}");
        assert!(r.stdout.contains("%posttrans"), "{case}: {r:#?}");
        assert!(lab.root.join("pkg-restart").exists(), "{case}");
        let r = lab.package(&["--package-verify"]);
        assert_eq!(r.status, status, "{case}: {r:#?}");
        assert_eq!(lab.root.join("pkg-restart").exists(), status != 0, "{case}");
        if status != 0 {
            assert!(
                r.stderr
                    .contains("logged no 'watchdog PID registered in PROTECTED_PIDS'"),
                "{r:#?}"
            );
        }
    }
    // nothing restarted (a first install): nothing checked
    let lab = Lab::new("rpm-first");
    let r = lab.package(&["--package-verify"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(r.calls.is_empty(), "{r:#?}");
    let r = lab.package(&["--defer-health-check"]);
    assert_eq!(r.status, 2, "{r:#?}");
}

/// The hooks wire it: the deb configure step checks, the rpm %post defers
/// to a %posttrans that runs --package-verify, and mk-packages.sh puts
/// that scriptlet in the .rpm only.
#[test]
fn the_package_scripts_run_the_health_check() {
    let post = read("deploy/release/pkg/postinst.sh");
    let deb = section(
        "deploy/release/pkg/postinst.sh",
        "    configure)\n",
        "    [1-9]*)\n",
    );
    assert!(deb.contains("install.sh --package-configure\n"), "{deb}");
    let rpm = section(
        "deploy/release/pkg/postinst.sh",
        "    [1-9]*)\n",
        "        ;;\n    abort-",
    );
    assert!(
        rpm.contains("--package-configure --defer-health-check"),
        "{rpm}"
    );
    assert!(post.contains("restart_stopped || exit 1"));
    let posttrans = read("deploy/release/pkg/posttrans.sh");
    assert!(
        posttrans.contains("install.sh --package-verify || exit 1"),
        "{posttrans}"
    );
    let mk = read("deploy/release/mk-packages.sh");
    assert!(mk.contains("for s in preinst postinst prerm postrm posttrans; do"));
    assert!(mk.contains("%posttrans -p /bin/sh\n$(body posttrans)"));
    assert!(
        mk.contains("for s in preinst postinst prerm postrm; do install -m 0755"),
        "the .deb carries no posttrans"
    );
    let wf = read(".github/workflows/release.yml");
    assert!(wf.contains("grep -c 'scriptlet (using /bin/sh)')\" = 5"));
    for s in ["postinst.sh", "posttrans.sh"] {
        let out = Command::new("sh")
            .arg("-n")
            .arg(repo_root().join("deploy/release/pkg").join(s))
            .output()
            .unwrap();
        assert!(out.status.success(), "{s}: {out:?}");
    }
}

/// R14a: run `body` (a block of an install script) under bash with stub
/// `getent`, `id`, `useradd`, `userdel` that record their calls;
/// `present`: the accounts the host already has, `tools`: whether
/// useradd/userdel exist. An account present is the one install.sh
/// creates (uid and gid 990, nologin, a locked password, its own group)
/// unless [`accounts_run_as`] gives its entries.
fn accounts_run(case: &str, body: &str, present: &[&str], tools: bool) -> (Run, Vec<String>) {
    let entries: Vec<(&str, Account)> = present.iter().map(|u| (*u, Account::default())).collect();
    accounts_run_as(case, body, &entries, tools)
}

/// An existing account's entries, for the stubs (review of #480, F11).
#[derive(Clone)]
struct Account {
    uid: &'static str,
    gid: &'static str,
    shell: &'static str,
    /// The shadow file's password field (`None`: no shadow entry).
    shadow: Option<&'static str>,
    /// `id -G` (`None`: the gid alone).
    groups: Option<&'static str>,
}

impl Default for Account {
    fn default() -> Self {
        Account {
            uid: "990",
            gid: "990",
            shell: "/usr/sbin/nologin",
            shadow: Some("!"),
            groups: None,
        }
    }
}

/// [`accounts_run_as`] with the running agent's pid (`None`: no agent) and
/// the processes `/proc` holds: (pid, uid, parent).
fn accounts_run_procs(
    case: &str,
    body: &str,
    present: &[(&str, Account)],
    agent: Option<u32>,
    procs: &[(u32, u32, u32)],
) -> (Run, Vec<String>) {
    let mut setup = String::new();
    if let Some(a) = agent {
        setup.push_str(&format!("echo {a} > \"$NN_TEST_DIR/agent.pid\"\n"));
    }
    for (pid, uid, ppid) in procs {
        setup.push_str(&format!(
            "mkdir -p \"$NN_TEST_DIR/proc/{pid}\"\n\
             printf 'Name:\\tx\\nPPid:\\t{ppid}\\nUid:\\t{uid}\\t{uid}\\t{uid}\\t{uid}\\n' \
             > \"$NN_TEST_DIR/proc/{pid}/status\"\n"
        ));
    }
    accounts_run_as(case, &format!("{setup}{body}"), present, true)
}

fn accounts_run_as(
    case: &str,
    body: &str,
    present: &[(&str, Account)],
    tools: bool,
) -> (Run, Vec<String>) {
    let dir = case_dir(case);
    let stub = dir.join("stub");
    fs::create_dir_all(&stub).unwrap();
    for (u, a) in present {
        fs::write(
            dir.join(format!("user.{u}")),
            format!("{u}:x:{}:{}::/nonexistent:{}\n", a.uid, a.gid, a.shell),
        )
        .unwrap();
        if let Some(pw) = a.shadow {
            fs::write(
                dir.join(format!("shadow.{u}")),
                format!("{u}:{pw}:19000::::::\n"),
            )
            .unwrap();
        }
        fs::write(
            dir.join(format!("groups.{u}")),
            format!("{}\n", a.groups.unwrap_or(a.gid)),
        )
        .unwrap();
    }
    fs::write(dir.join("login.defs"), "UID_MIN 1000\nGID_MIN 1000\n").unwrap();
    fs::create_dir_all(dir.join("proc")).unwrap();
    write_exec(
        &stub.join("systemctl"),
        r#"[ -e "$NN_TEST_DIR/agent.pid" ] && cat "$NN_TEST_DIR/agent.pid""#,
    );
    write_exec(
        &stub.join("getent"),
        r#"case $1 in
  passwd) if [ $# = 1 ]; then cat "$NN_TEST_DIR"/user.* 2>/dev/null; true; else
            [ -e "$NN_TEST_DIR/user.$2" ] && cat "$NN_TEST_DIR/user.$2"; fi ;;
  shadow) [ -e "$NN_TEST_DIR/shadow.$2" ] && cat "$NN_TEST_DIR/shadow.$2" ;;
  *) exit 2 ;;
esac"#,
    );
    write_exec(
        &stub.join("id"),
        r#"[ "$1" = -G ] && [ -e "$NN_TEST_DIR/groups.$2" ] && cat "$NN_TEST_DIR/groups.$2""#,
    );
    // the tools the check reads with
    for t in ["awk", "cut", "cat"] {
        if let Some(p) = ["/usr/bin", "/bin"]
            .iter()
            .map(|d| Path::new(d).join(t))
            .find(|p| p.exists())
        {
            let _ = std::os::unix::fs::symlink(p, stub.join(t));
        }
    }
    if tools {
        write_exec(
            &stub.join("useradd"),
            r#"echo "useradd $*" >> "$NN_TEST_DIR/calls"; for u; do :; done; echo "$u:x:991:991::/nonexistent:/usr/sbin/nologin" > "$NN_TEST_DIR/user.$u""#,
        );
        write_exec(
            &stub.join("userdel"),
            r#"echo "userdel $*" >> "$NN_TEST_DIR/calls"; rm -f "$NN_TEST_DIR/user.$1" "$NN_TEST_DIR/shadow.$1" "$NN_TEST_DIR/groups.$1""#,
        );
    }
    // `command -v` must not find the host's own tools
    let path = if tools {
        format!("{}:/usr/bin:/bin", stub.display())
    } else {
        format!("{}", stub.display())
    };
    let out = Command::new("/bin/bash")
        .arg("-c")
        .arg(format!(
            "set -euo pipefail\nlog() {{ echo \"$*\"; }}\n{body}\necho \"RESULT ok\"\n"
        ))
        .env("PATH", path)
        .env("NN_TEST_DIR", &dir)
        .output()
        .expect("bash runs");
    let calls: Vec<String> = fs::read_to_string(dir.join("calls"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let left = [
        "northnarrow-scan",
        "northnarrow-worker",
        "northnarrow-export",
    ]
    .iter()
    .filter(|u| dir.join(format!("user.{u}")).exists())
    .map(|u| u.to_string())
    .collect();
    (
        Run {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            calls,
        },
        left,
    )
}

/// The account lines of install.sh after the block: its two calls.
fn install_accounts_body() -> String {
    let text = read("deploy/install.sh");
    let block = block("deploy/install.sh", "system_users");
    let after = &text[text.find("# <<< system_users").unwrap() + "# <<< system_users".len()..];
    let calls: String = after
        .lines()
        .skip(1)
        .take_while(|l| l.starts_with("ensure_system_user") || l.starts_with("    \""))
        .collect::<Vec<_>>()
        .join("\n");
    format!("{}\n{block}\n{calls}", check_accounts_body())
}

/// Review of #480 (F11): install.sh's check of the accounts that already
/// exist, and its two calls.
fn check_accounts_body() -> String {
    let text = read("deploy/install.sh");
    let block = block("deploy/install.sh", "system_user_check");
    let after =
        &text[text.find("# <<< system_user_check").unwrap() + "# <<< system_user_check".len()..];
    let calls: String = after
        .lines()
        .skip(1)
        .take_while(|l| l.starts_with("check_system_user"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        calls,
        "check_system_user \"$SCAN_USER\"\ncheck_system_user \"$WORKER_USER\"\n\
         check_system_user \"$EXPORT_USER\""
    );
    format!(
        "SCAN_USER=northnarrow-scan\nWORKER_USER=northnarrow-worker\n\
         EXPORT_USER=northnarrow-export\n\
         LOGIN_DEFS=$NN_TEST_DIR/login.defs\nPROC_ROOT=$NN_TEST_DIR/proc\n{block}\n{calls}"
    )
}

/// Review of #480 (F11): an account of the agent's names that exists is
/// used as it is, so install.sh refuses one it would not have created —
/// root's ids, a login-range uid or gid, a login shell, a usable password
/// or none, another group — with a message that names what is wrong, and
/// before anything on the host changes; the account it creates passes,
/// and so does one without a shadow entry.
#[test]
fn install_refuses_an_existing_account_it_would_not_have_created() {
    let body = check_accounts_body();
    let ok = Account::default();
    let scan = Account {
        uid: "989",
        gid: "989",
        ..ok.clone()
    };
    let (r, _) = accounts_run_as(
        "accounts-check-ok",
        &body,
        &[
            ("northnarrow-scan", scan),
            ("northnarrow-worker", ok.clone()),
        ],
        true,
    );
    assert!(r.stdout.contains("RESULT ok"), "{r:#?}");
    let (r, _) = accounts_run_as(
        "accounts-check-false-no-shadow",
        &body,
        &[(
            "northnarrow-worker",
            Account {
                shell: "/bin/false",
                shadow: None,
                ..ok.clone()
            },
        )],
        true,
    );
    assert!(r.stdout.contains("RESULT ok"), "{r:#?}");
    // an upgrade: the running agent's worker runs as the account
    let (r, _) = accounts_run_procs(
        "accounts-check-agent-child",
        &body,
        &[("northnarrow-worker", ok.clone())],
        Some(4000),
        &[(4001, 990, 4000)],
    );
    assert!(r.stdout.contains("RESULT ok"), "{r:#?}");
    // another process as the account (no agent, or not its child), a uid
    // another account shares
    for (case, agent, procs, why) in [
        (
            "foreign-process",
            Some(4000),
            vec![(4001, 990, 4000), (4100, 990, 1)],
            "process 4100 runs as it and is not the agent's child",
        ),
        (
            "process-no-agent",
            None,
            vec![(4001, 990, 4000)],
            "process 4001 runs as it",
        ),
    ] {
        let (r, _) = accounts_run_procs(
            &format!("accounts-check-{case}"),
            &body,
            &[("northnarrow-worker", ok.clone())],
            agent,
            &procs,
        );
        assert_eq!(r.status, 1, "{case}: {r:#?}");
        assert!(r.stderr.contains(why), "{case}: {r:#?}");
    }
    let (r, _) = accounts_run_as(
        "accounts-check-shared-uid",
        &body,
        &[
            ("northnarrow-worker", ok.clone()),
            ("northnarrow-scan", ok.clone()),
        ],
        true,
    );
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        r.stderr.contains("the existing account northnarrow-scan")
            && r.stderr.contains("uid 990 shared with northnarrow-worker"),
        "{r:#?}"
    );
    let bad: [(&str, Account, &str); 8] = [
        (
            "root-uid",
            Account {
                uid: "0",
                ..ok.clone()
            },
            "root's",
        ),
        (
            "root-gid",
            Account {
                gid: "0",
                ..ok.clone()
            },
            "root's",
        ),
        (
            "login-uid",
            Account {
                uid: "1001",
                ..ok.clone()
            },
            "not a system account",
        ),
        (
            "login-gid",
            Account {
                gid: "1001",
                groups: Some("1001"),
                ..ok.clone()
            },
            "not a system account",
        ),
        (
            "shell",
            Account {
                shell: "/bin/bash",
                ..ok.clone()
            },
            "its shell is '/bin/bash'",
        ),
        (
            "password",
            Account {
                shadow: Some("$6$salt$hash"),
                ..ok.clone()
            },
            "a usable password",
        ),
        (
            "empty-password",
            Account {
                shadow: Some(""),
                ..ok.clone()
            },
            "a usable password",
        ),
        (
            "groups",
            Account {
                groups: Some("990 27"),
                ..ok.clone()
            },
            "groups '990 27'",
        ),
    ];
    for (case, account, why) in bad {
        for who in ["northnarrow-worker", "northnarrow-scan"] {
            let (r, _) = accounts_run_as(
                &format!("accounts-check-{case}-{who}"),
                &body,
                &[(who, account.clone())],
                true,
            );
            assert_eq!(r.status, 1, "{case} {who}: {r:#?}");
            assert!(!r.stdout.contains("RESULT ok"), "{case} {who}: {r:#?}");
            assert!(
                r.stderr.contains(&format!(
                    "the existing account {who} is not the unprivileged"
                )) && r.stderr.contains(why)
                    && r.stderr.contains("Refused"),
                "{case} {who}: {r:#?}"
            );
            assert!(r.calls.is_empty(), "nothing changed: {r:#?}");
        }
    }
    // the check runs before anything on the host changes: in the
    // preflight, before the transaction and the stop of a running install
    let text = read("deploy/install.sh");
    let at = text.find("check_system_user \"$WORKER_USER\"").unwrap();
    assert!(
        at < text
            .find("# Lab PR 220: replacing an install is a transaction")
            .unwrap()
    );
    assert!(at < text.find("\nstop_nn_unit() {").unwrap());
    assert!(at > text.find("\nrequire_nft\n").unwrap());
}

/// R14a: install.sh creates the workers' account as it creates the
/// scanner's — a system user, its own group, no home, no shell — once, in a
/// full install and the packages' configure step alike (the block runs in
/// both); an account that exists is kept; without useradd it warns and the
/// install goes on.
#[test]
fn install_creates_the_worker_and_scanner_accounts() {
    let body = install_accounts_body();
    let (r, left) = accounts_run("accounts-new", &body, &[], true);
    assert!(r.stdout.contains("RESULT ok"), "{r:#?}");
    assert_eq!(
        left,
        [
            "northnarrow-scan",
            "northnarrow-worker",
            "northnarrow-export"
        ]
    );
    for u in [
        "northnarrow-scan",
        "northnarrow-worker",
        "northnarrow-export",
    ] {
        let call = r
            .calls
            .iter()
            .find(|c| c.ends_with(&format!(" {u}")))
            .unwrap_or_else(|| panic!("no useradd for {u}: {r:#?}"));
        for flag in [
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir /nonexistent",
            "--shell",
        ] {
            assert!(call.contains(flag), "{u}: {flag} in {call}");
        }
        assert!(call.contains("nologin"), "{call}");
    }
    let (r, _) = accounts_run("accounts-kept", &body, &["northnarrow-worker"], true);
    assert!(r.stdout.contains("RESULT ok"), "{r:#?}");
    assert_eq!(r.calls.len(), 2, "only the missing ones: {r:#?}");
    assert!(r.calls[0].ends_with(" northnarrow-scan"));
    assert!(r.calls[1].ends_with(" northnarrow-export"));
    let (r, left) = accounts_run("accounts-no-useradd", &body, &[], false);
    assert!(r.stdout.contains("RESULT ok"), "{r:#?}");
    assert!(left.is_empty());
    assert!(r.stderr.contains("no northnarrow-worker account"), "{r:#?}");
    // the block is reached in the configure mode too: after the full
    // mode's binary switch, before the units start
    let text = read("deploy/install.sh");
    let at = text.find("# >>> system_users").unwrap();
    assert!(
        text.find("if [[ $MODE == configure ]]; then\n    # Migration")
            .unwrap()
            < at
    );
    assert!(
        at < text
            .rfind("start_units \"${UNITS_TO_RESTART[@]}\"")
            .unwrap()
    );
}

/// R14a: uninstall.sh removes both accounts (their own groups with them),
/// and only the ones that exist.
#[test]
fn uninstall_removes_the_worker_and_scanner_accounts() {
    let body = block("deploy/uninstall.sh", "remove_users");
    let (r, left) = accounts_run(
        "accounts-removed",
        &body,
        &[
            "northnarrow-scan",
            "northnarrow-worker",
            "northnarrow-export",
        ],
        true,
    );
    assert!(r.stdout.contains("RESULT ok"), "{r:#?}");
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(
        r.calls,
        [
            "userdel northnarrow-scan",
            "userdel northnarrow-worker",
            "userdel northnarrow-export"
        ]
    );
    let (r, _) = accounts_run("accounts-one-left", &body, &["northnarrow-worker"], true);
    assert_eq!(r.calls, ["userdel northnarrow-worker"]);
}

/// Lot 2.4a, the lab round on Ubuntu 24.04: /run is mounted noexec there,
/// and the tree's agent staged under it was refused (exit 126: no version,
/// the drop-in check skipped). The copy goes to the first directory of
/// STAGE_ROOT whose file system allows exec (findmnt's options), and none
/// that does is a refusal, never a copy under a noexec mount.
#[test]
fn the_tree_agent_is_staged_where_exec_is_allowed() {
    let dir = case_dir("stage-exec");
    let (noexec, exec, bin) = (dir.join("run"), dir.join("varlib"), dir.join("bin"));
    for d in [&noexec, &exec, &bin] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(dir.join("agent"), "#!/bin/sh\necho northnarrow-agent 9\n").unwrap();
    // findmnt as on Ubuntu: /run noexec, the rest not
    write_exec(
        &bin.join("findmnt"),
        &format!(
            "case \"$4\" in {}*) echo rw,nosuid,nodev,noexec,relatime ;; *) echo rw,relatime ;; esac",
            noexec.display()
        ),
    );
    let fns = [
        "exec_allowed_under",
        "stage_tree_agent",
        "unstage_tree_agent",
    ]
    .map(|f| shell_fn("deploy/install.sh", f))
    .join("\n");
    let run = |roots: String| {
        Command::new("bash")
            .arg("-c")
            .arg(format!(
                "set -uo pipefail\nTREE_AGENT=\"\"\n{fns}\nstage_tree_agent || {{ echo refused; exit 0; }}\necho \"$TREE_AGENT\"; \"$TREE_AGENT\""
            ))
            .env("STAGE_ROOT", roots)
            .env("AGENT_BIN", dir.join("agent"))
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .output()
            .expect("bash runs")
    };
    let out = run(format!("{} {}", noexec.display(), exec.display()));
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let staged = text.lines().next().unwrap_or_default().to_string();
    assert!(
        staged.starts_with(&format!("{}/nn-install-stage.", exec.display())),
        "the copy is staged where exec is allowed, not under the noexec /run: {text}"
    );
    assert!(text.contains("northnarrow-agent 9"), "{text}");
    assert_eq!(
        fs::read_dir(&noexec).unwrap().count(),
        0,
        "nothing is left under the noexec directory"
    );
    let out = run(noexec.display().to_string());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "refused",
        "no directory that allows exec: refused"
    );
    assert_eq!(fs::read_dir(&noexec).unwrap().count(), 0);
}

/// Lot 2.4a, the lab round on Ubuntu 24.04: `uninstall.sh --purge` inside
/// the window per process tree removed the pin root, then the tracker's
/// directories beside it from processes forked once the pin root's programs
/// (the window's member tracking) were gone: refused, the pins left, the
/// uninstall stopped. The tracker's directories go first. The stub `rm`
/// refuses a tracker directory once the pin root is gone, as the lab did.
#[test]
fn uninstall_removes_the_tracker_pins_before_the_pin_root() {
    let dir = case_dir("tracker-first");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    for d in [
        "pins",
        "pins-cgroup-join-v2_0",
        "pins-sysctl",
        "pins-module-writes",
    ] {
        fs::create_dir_all(dir.join(d)).unwrap();
        fs::write(dir.join(d).join("link_x"), "").unwrap();
    }
    write_exec(
        &bin.join("rm"),
        r#"for a; do case "$a" in -*) ;; *) t=$a ;; esac; done
case "$t" in *-cgroup-join-*|*-sysctl|*-module-writes) [ -d "$BPFFS_ROOT" ] || exit 1 ;; esac
exec /bin/rm "$@""#,
    );
    let fns = [
        "tracker_pin_dirs",
        "pins_present",
        "rm_pin_root",
        "remove_pins",
    ]
    .map(|f| shell_fn("deploy/uninstall.sh", f))
    .join("\n");
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!(
            "set -uo pipefail\n{fns}\nremove_pins\npins_present && echo left || echo gone"
        ))
        .env("BPFFS_ROOT", dir.join("pins"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .expect("bash runs");
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.trim(), "gone", "{out:?}");
    for d in [
        "pins",
        "pins-cgroup-join-v2_0",
        "pins-sysctl",
        "pins-module-writes",
    ] {
        assert!(!dir.join(d).exists(), "{d} removed: {out:?}");
    }
}

/// The text of shell function `name` in `rel`: from `name() {` to the first
/// line that is `}`.
fn shell_fn(rel: &str, name: &str) -> String {
    let text = read(rel);
    let start = text
        .find(&format!("\n{name}() {{"))
        .unwrap_or_else(|| panic!("{rel}: no {name}()"))
        + 1;
    let end = text[start..]
        .find("\n}\n")
        .map(|i| start + i + 3)
        .unwrap_or_else(|| panic!("{rel}: {name}() not closed"));
    text[start..end].to_string()
}

/// Lot 277 (the re-review of #494, R2): the start-in-cgroup tracker's
/// programs, pinned beside the pin root, outlive an upgrade on purpose —
/// `install.sh --upgrade` does not wait for the ids the agent lists as
/// `kept`, and `uninstall.sh` waits for every id and removes the tracker's
/// pin directories with the root.
#[test]
fn an_upgrade_keeps_the_tracker_and_an_uninstall_removes_it() {
    let dir = case_dir("tracker-kept");
    let ids = dir.join("own-ids");
    fs::write(
        &ids,
        "# northnarrow-agent pid 7: loaded BPF programs (id name [kept])\n\
         12 task_kill\n40 cgroup_join_mark kept\n41 cgroup_join_src kept\n9 file_open\n",
    )
    .unwrap();
    let run = |rel: &str, body: &str| {
        let out = Command::new("bash")
            .arg("-c")
            .arg(format!("set -euo pipefail\n{body}"))
            .env("OWN_IDS_FILE", &ids)
            .env("BPFFS_ROOT", dir.join("pins"))
            .output()
            .expect("bash runs");
        assert!(
            out.status.success(),
            "{rel}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let install = shell_fn("deploy/install.sh", "read_own_prog_ids");
    assert_eq!(
        run("install.sh", &format!("{install}\nread_own_prog_ids")),
        "9 12",
        "the upgrade waits for the pin root's programs only"
    );
    let uninstall = shell_fn("deploy/uninstall.sh", "read_own_prog_ids");
    assert_eq!(
        run("uninstall.sh", &format!("{uninstall}\nread_own_prog_ids")),
        "9 12 40 41",
        "the uninstall waits for every program"
    );
    // the uninstall's removal: the root and every tracker directory beside it
    for d in [
        "pins",
        "pins-cgroup-join-v1-64",
        "pins-cgroup-join-v2-262144",
    ] {
        fs::create_dir_all(dir.join(d)).unwrap();
        fs::write(dir.join(d).join("link_x"), "").unwrap();
    }
    fs::create_dir_all(dir.join("pins-other")).unwrap();
    // lot 359: remove_pins unmounts the pin root's lock first (rm_pin_root)
    let fns = [
        "tracker_pin_dirs",
        "pins_present",
        "rm_pin_root",
        "remove_pins",
    ]
    .map(|f| shell_fn("deploy/uninstall.sh", f))
    .join("\n");
    let listed = run("uninstall.sh", &format!("{fns}\ntracker_pin_dirs"));
    assert_eq!(
        listed.lines().collect::<Vec<_>>(),
        [
            dir.join("pins-cgroup-join-v1-64").display().to_string(),
            dir.join("pins-cgroup-join-v2-262144").display().to_string(),
        ],
        "the tracker's directories, beside the root"
    );
    // with the root already gone, the tracker's directories alone are pins
    fs::rename(dir.join("pins"), dir.join("pins-moved-away")).unwrap();
    assert_eq!(
        run(
            "uninstall.sh",
            &format!("{fns}\npins_present && echo present")
        ),
        "present"
    );
    fs::rename(dir.join("pins-moved-away"), dir.join("pins")).unwrap();
    assert_eq!(
        run(
            "uninstall.sh",
            &format!("{fns}\npins_present && echo present\nremove_pins\npins_present || echo gone")
        ),
        "present\ngone"
    );
    for d in [
        "pins",
        "pins-cgroup-join-v1-64",
        "pins-cgroup-join-v2-262144",
    ] {
        assert!(!dir.join(d).exists(), "{d} left by the uninstall");
    }
    assert!(
        dir.join("pins-other").exists(),
        "only the tracker's directories"
    );
    // install.sh's purge of the root leaves the tracker's directory
    fs::create_dir_all(dir.join("pins/x")).unwrap();
    fs::create_dir_all(dir.join("pins-cgroup-join-v1-64")).unwrap();
    // lot 359: the purge unmounts the pin root's lock first (rm_pin_root)
    let purge = ["rm_pin_root", "purge_pin_root"]
        .map(|f| shell_fn("deploy/install.sh", f))
        .join("\n");
    run("install.sh", &format!("{purge}\npurge_pin_root"));
    assert!(!dir.join("pins").exists());
    assert!(
        dir.join("pins-cgroup-join-v1-64").exists(),
        "the upgrade keeps the tracker's pins"
    );
}

// ── lot 341 (alpha 2/4): the profile, the start, the support check and the
// summary a tester meets ──────────────────────────────────────────────────

/// `install_profile <manifest> <asked>` from install.sh: (status, stdout,
/// stderr).
fn install_profile_of(case: &str, manifest: Option<&str>, asked: &str) -> (i32, String, String) {
    let dir = case_dir(case);
    let file = dir.join("install-manifest.json");
    if let Some(m) = manifest {
        fs::write(&file, m).unwrap();
    }
    let script = format!(
        "set -euo pipefail\n{}\ninstall_profile \"$1\" \"$2\"\n",
        block("deploy/install.sh", "install_profile")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&file)
        .arg(asked)
        .output()
        .expect("bash runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// Named (lot 341): a fresh install records `alpha` (or the profile asked
/// for); an install keeps the one it has — one older than the field keeps
/// none (its agent enforces) — and a `--profile` that would switch an
/// installed agent is refused, naming the signed way.
#[test]
fn a_fresh_install_is_alpha_and_an_install_keeps_its_profile() {
    assert_eq!(install_profile_of("p-fresh", None, "").1, "alpha");
    assert_eq!(
        install_profile_of("p-fresh-enf", None, "enforcing").1,
        "enforcing"
    );
    let alpha = "{\n  \"version\": \"0.1.0\",\n  \"profile\": \"alpha\"\n}\n";
    assert_eq!(install_profile_of("p-keep", Some(alpha), "").1, "alpha");
    assert_eq!(
        install_profile_of("p-same", Some(alpha), "alpha").1,
        "alpha"
    );
    let (status, out, err) = install_profile_of("p-switch", Some(alpha), "enforcing");
    assert_eq!(status, 2, "{out} {err}");
    assert!(
        err.contains("nn-admin config overlay set profile") && err.contains("Nothing was changed"),
        "{err}"
    );
    // an install older than the field: none recorded, its agent enforces
    let old = "{\n  \"version\": \"0.0.1\",\n  \"profile\": null\n}\n";
    assert_eq!(install_profile_of("p-old", Some(old), "").1, "");
    assert_eq!(install_profile_of("p-old-legacy", Some("{}"), "").1, "");
    assert_eq!(
        install_profile_of("p-old-enf", Some(old), "enforcing").1,
        "enforcing"
    );
    assert_eq!(install_profile_of("p-old-alpha", Some(old), "alpha").0, 2);
}

/// `host_support_check` from install.sh on the host facts under `dir`:
/// (status, stdout, stderr).
fn host_support(dir: &Path, extra: &str) -> (i32, String, String) {
    let script = format!(
        "set -euo pipefail\nT='{t}'\n{facts}\nUPGRADE=0\n{extra}\n{}\nhost_support_check\n",
        block("deploy/install.sh", "host_support"),
        t = dir.display(),
        facts = HOST_FACTS,
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.join("stub").display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("NN_TEST_DIR", dir)
        .output()
        .expect("bash runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// Named (lot 341): a host this release cannot run on is refused before
/// anything changes, each reason with what to do; the BPF LSM and bpffs are
/// asked for only when the units are to start now; a distribution outside
/// the verified matrix is said, not refused.
#[test]
fn a_host_the_release_cannot_run_on_is_refused_with_what_to_do() {
    let h = Host::new("host-support", &[], false, false);
    let d = &h.dir;
    let (status, out, err) = host_support(d, "");
    assert_eq!(status, 0, "a supported host: {out} {err}");
    assert!(!out.contains("NOTE"), "{out}");
    // each fact, alone
    for (what, setup, extra, want) in [
        (
            "arch",
            "echo aarch64 > \"$T/host/arch\"",
            "",
            "built for x86_64 only",
        ),
        (
            "systemd",
            "rmdir \"$T/host/systemd\"",
            "",
            "systemd is not the init system",
        ),
        ("btf", "rm \"$T/host/btf\"", "", "CONFIG_DEBUG_INFO_BTF=y"),
        (
            "kernel",
            "",
            "BTF_RC=2; BTF_VERDICT='btf-check x: NOT SUPPORTED — 3 field(s)'",
            "is NOT SUPPORTED by this release",
        ),
        ("unreadable", "", "BTF_RC=3", "could not be read"),
        (
            "lsm",
            "echo lockdown,capability > \"$T/host/lsm\"",
            "",
            "add 'bpf' to the kernel's lsm= list",
        ),
        (
            "bpffs",
            ": > \"$T/host/no-bpffs\"",
            "",
            "bpffs is not mounted",
        ),
    ] {
        let case = Host::new(&format!("host-support-{what}"), &[], false, false);
        let pre = Command::new("bash")
            .arg("-c")
            .arg(format!("T='{}'\n{setup}", case.dir.display()))
            .status()
            .unwrap();
        assert!(pre.success(), "{what}");
        let (status, out, err) = host_support(&case.dir, extra);
        assert_eq!(status, 1, "{what}: {out} {err}");
        assert!(
            err.contains("cannot run NorthNarrow — nothing was changed") && err.contains(want),
            "{what}: {err}"
        );
        assert!(err.contains("KERNEL_COMPATIBILITY.md"), "{what}: {err}");
    }
    // the BPF LSM off is no refusal when the units are not started now
    let lsm = Host::new("host-support-lsm-later", &[], false, false);
    fs::write(lsm.dir.join("host/lsm"), "lockdown,capability\n").unwrap();
    let (status, _, err) = host_support(&lsm.dir, "ENABLE_AT_BOOT=0");
    assert_eq!(status, 0, "{err}");
    // a distribution outside the verified matrix: said, installed
    let other = Host::new("host-support-arch-linux", &[], false, false);
    fs::write(other.dir.join("host/os-release"), "ID=arch\n").unwrap();
    let (status, out, _) = host_support(&other.dir, "");
    assert_eq!(status, 0);
    assert!(
        out.contains("NOTE: arch") && out.contains("not in the verified matrix"),
        "{out}"
    );
}

/// `install_summary` from install.sh with `vars` set: its stdout.
fn install_summary(case: &str, vars: &str, key_on_host: bool) -> String {
    let dir = case_dir(case);
    let key = dir.join("northnarrow-admin.key");
    if key_on_host {
        fs::write(&key, "k").unwrap();
    }
    let script = format!(
        "set -euo pipefail\nADMIN_KEY_OUT='{}'; REPO_ROOT=/opt/northnarrow-0.1.0; STATE_DIR=/var/lib/northnarrow\n{vars}\n{}\ninstall_summary\n",
        key.display(),
        block("deploy/install.sh", "install_summary")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// Named (lot 341): the summary says the profile, whether the agent runs,
/// where the records are, how to see the status and how to uninstall.
#[test]
fn the_install_summary_says_profile_records_status_and_uninstall() {
    let s = install_summary(
        "summary-alpha",
        "PROFILE_RECORDED=alpha; STARTED_NOW=1; MODE=full",
        true,
    );
    let key = case_dir("summary-alpha-key-path")
        .parent()
        .unwrap()
        .join("summary-alpha/northnarrow-admin.key");
    let key = key.display();
    for want in [
        "NorthNarrow is installed.",
        "profile   : alpha — observe-only: nothing of yours is killed, blocked or quarantined",
        "self-protection stay enforced: foreign tracing BPF programs (bpftrace, BCC),",
        "bpf tools : refused (bpftrace, BCC) — install with --allow-bpf-tools, or sign",
        "running   : yes — agent and watchdog active, started again at every boot",
        &format!("status    : sudo nn-admin status --key {key}"),
        &format!(
            "records   : sudo nn-admin detections --key {key}   (signed, in /var/lib/northnarrow)"
        ),
        "logs: journalctl --namespace=northnarrow -u northnarrow-agent",
        &format!(
            "uninstall : sudo /opt/northnarrow-0.1.0/deploy/uninstall.sh --purge --grant-key {key}"
        ),
        &format!("admin key : {key} — it switches the profile"),
        "docs/operator/ALPHA_PROFILE.md",
    ] {
        assert!(s.contains(want), "{want:?} not in:\n{s}");
    }
    let s = install_summary(
        "summary-enforcing",
        "PROFILE_RECORDED=enforcing; STARTED_NOW=0; MODE=full",
        false,
    );
    assert!(
        s.contains("profile   : enforcing — the agent's responses run"),
        "{s}"
    );
    assert!(
        s.contains("running   : no — start it (and at every boot): sudo systemctl enable --now"),
        "{s}"
    );
    assert!(s.contains("--key <your admin key>"), "{s}");
    assert!(!s.contains("admin key :"), "{s}");
    // an install older than the profile reads as enforcing
    let s = install_summary(
        "summary-none",
        "PROFILE_RECORDED=; STARTED_NOW=0; MODE=configure",
        false,
    );
    assert!(s.contains("profile   : enforcing"), "{s}");
    assert!(
        s.contains("uninstall : remove the northnarrow package"),
        "{s}"
    );
}

/// Named (lot 341): a fresh install starts the agent, then the watchdog,
/// enables both at boot, passes the health check and records `alpha`; an
/// upgrade keeps the profile; a `--profile` that would switch it is
/// refused before anything is stopped.
#[test]
fn a_fresh_install_starts_and_enables_the_units_in_alpha() {
    let lab = Lab::new("fresh-enabled");
    let r = lab.install_as("old", &["--source-tree"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(
        started(&r, "northnarrow-agent"),
        ["northnarrow-agent 0.0.1"]
    );
    assert_eq!(started(&r, "northnarrow-watchdog").len(), 1, "{r:#?}");
    let agent = r
        .index("systemctl enable --now northnarrow-agent.service")
        .expect("agent enabled");
    let wd = r
        .index("systemctl enable --now northnarrow-watchdog.service")
        .expect("watchdog enabled");
    assert!(agent < wd, "the agent first: {:?}", r.calls);
    assert!(lab.root.join("enabled.northnarrow-agent").exists());
    assert!(lab.root.join("enabled.northnarrow-watchdog").exists());
    assert_eq!(lab.state("northnarrow-agent"), "active");
    assert!(r.stdout.contains("profile   : alpha"), "{}", r.stdout);
    assert!(r.stdout.contains("running   : yes"), "{}", r.stdout);
    let manifest = fs::read_to_string(lab.root.join("etc/install-manifest.json")).unwrap();
    assert!(manifest.contains("\"profile\": \"alpha\""), "{manifest}");
    // an upgrade keeps it
    let r = lab.upgrade();
    assert_eq!(r.status, 0, "{r:#?}");
    let manifest = fs::read_to_string(lab.root.join("etc/install-manifest.json")).unwrap();
    assert!(manifest.contains("\"profile\": \"alpha\""), "{manifest}");
    // a switch through install.sh is refused, nothing stopped
    let key = lab.key();
    let r = lab.install(
        "new",
        &[
            "--source-tree",
            "--upgrade",
            "--grant-key",
            &key,
            "--profile",
            "enforcing",
        ],
    );
    assert_eq!(r.status, 2, "{r:#?}");
    assert!(
        r.stderr.contains("nn-admin config overlay set profile"),
        "{r:#?}"
    );
    assert!(
        !r.calls.iter().any(|c| c.starts_with("systemctl kill")),
        "{r:#?}"
    );
    assert_eq!(lab.state("northnarrow-agent"), "active");
}

/// Named (lot 341): `--no-enable` leaves the units stopped and not enabled,
/// and says how to start them; `--profile enforcing` on a fresh install is
/// recorded.
#[test]
fn no_enable_leaves_the_units_stopped_and_says_how_to_start() {
    let lab = Lab::new("fresh-no-enable");
    let r = lab.install("old", &["--source-tree", "--profile", "enforcing"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(started(&r, "northnarrow-agent").is_empty(), "{r:#?}");
    assert!(
        !r.calls.iter().any(|c| c.contains("enable --now")),
        "{r:#?}"
    );
    assert!(!lab.root.join("enabled.northnarrow-agent").exists());
    assert!(
        r.stdout.contains("running   : no — start it"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("profile   : enforcing"), "{}", r.stdout);
    let manifest = fs::read_to_string(lab.root.join("etc/install-manifest.json")).unwrap();
    assert!(
        manifest.contains("\"profile\": \"enforcing\""),
        "{manifest}"
    );
    // a bad value is a usage error
    let lab = Lab::new("fresh-bad-profile");
    let r = lab.install("old", &["--source-tree", "--profile", "observe"]);
    assert_eq!(r.status, 2, "{r:#?}");
    assert!(
        r.stderr.contains("--profile observe: alpha or enforcing"),
        "{r:#?}"
    );
}

/// Named (lot 341): the install's enable step is the operator's — agent
/// then watchdog, `enable --now`, skipped by `--no-enable`, never for units
/// started only for the window — followed by the upgrade's health check.
#[test]
fn the_fresh_install_start_is_enable_now_then_the_health_check() {
    let text = read("deploy/install.sh");
    let tail = &text[text.rfind("STARTED_NOW=0\n").expect("the start step")..];
    assert!(tail.contains(
        "if [[ $MODE == full ]] && (( ENABLE_AT_BOOT )) && (( ! STARTED_FOR_WINDOW )); then"
    ));
    let a = tail
        .find("systemctl enable --now northnarrow-agent.service")
        .unwrap();
    let w = tail
        .find("systemctl enable --now northnarrow-watchdog.service")
        .unwrap();
    let h = tail
        .find("upgrade_health_check northnarrow-agent northnarrow-watchdog")
        .unwrap();
    assert!(a < w && w < h);
    assert!(tail.trim_end().ends_with("install_summary"));
}

/// Named (lot 341): a wedged agent — active, not answering on its socket —
/// cannot open a window and its hooks refuse the stop: the uninstall
/// disables both units, schedules the rest for the next boot (a one-shot
/// running a copy of the script with the same options, `--at-boot`) and
/// exits 3, with or without a key; nothing else is removed, nothing is
/// granted. An agent that answers keeps the old behaviour.
#[test]
fn uninstall_finishes_a_wedged_agent_s_removal_at_the_next_boot() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    for key in [None, Some("key-role")] {
        let host = Host::new(
            &format!("uninstall-wedged-{}", key.is_some()),
            &both,
            true,
            true,
        );
        fs::write(host.dir.join("wedged"), "").unwrap();
        fs::write(
            host.dir.join("uninstall-self.sh"),
            "#!/bin/bash\n# the script\n",
        )
        .unwrap();
        fs::create_dir_all(host.dir.join("units")).unwrap();
        let r = host.uninstall(false, key);
        assert_eq!(r.status, 3, "{r:#?}");
        assert!(r.stderr.contains("WEDGED"), "{r:#?}");
        for u in ["northnarrow-watchdog", "northnarrow-agent"] {
            assert_eq!(
                r.called(&format!("systemctl disable {u}.service")),
                1,
                "{r:#?}"
            );
        }
        assert_eq!(
            r.called(GRANT),
            0,
            "no window asked of a wedged agent: {r:#?}"
        );
        assert!(
            r.called("systemctl enable northnarrow-uninstall.service") == 1,
            "{r:#?}"
        );
        let unit =
            fs::read_to_string(host.dir.join("units/northnarrow-uninstall.service")).unwrap();
        assert!(
            unit.contains(&format!(
                // lot 2.8i (the review of #689, F1): bash in privileged mode
                "ExecStart=/bin/bash -p {}/finish/uninstall.sh --yes --at-boot",
                host.dir.display()
            )),
            "{unit}"
        );
        assert!(unit.contains("Before=northnarrow-agent.service"), "{unit}");
        assert!(host.dir.join("finish/uninstall.sh").exists());
        assert!(r.stdout.contains("REBOOT NOW"), "{r:#?}");
        assert!(host.pins_left(), "nothing removed before the reboot");
    }
    // an installed agent that does not come up for the window (stale
    // protected pins, units stopped): wedged too, with the key
    let host = Host::new("uninstall-wedged-nostart", &[], true, true);
    fs::write(host.dir.join("start-fails"), "").unwrap();
    fs::write(host.dir.join("uninstall-self.sh"), "#!/bin/bash\n").unwrap();
    fs::create_dir_all(host.dir.join("units")).unwrap();
    let r = host.uninstall(false, Some("key-role"));
    assert_eq!(r.status, 3, "{r:#?}");
    assert!(
        r.stderr.contains("did not come up for the window"),
        "{r:#?}"
    );
    assert!(
        host.dir
            .join("units/northnarrow-uninstall.service")
            .exists()
    );
    // a disable that does not take: the mask named, nothing else changed
    let host = Host::new("uninstall-wedged-nodisable", &both, true, true);
    fs::write(host.dir.join("wedged"), "").unwrap();
    fs::write(host.dir.join("disable-fails"), "").unwrap();
    fs::create_dir_all(host.dir.join("units")).unwrap();
    let r = host.uninstall(false, None);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("systemd.mask="), "{r:#?}");
    assert!(
        !host
            .dir
            .join("units/northnarrow-uninstall.service")
            .exists()
    );
    assert!(!host.dir.join("finish").exists());
    // --purge reaches the boot-time run
    let host = Host::new("uninstall-wedged-purge", &both, true, true);
    fs::write(host.dir.join("wedged"), "").unwrap();
    fs::write(host.dir.join("uninstall-self.sh"), "#!/bin/bash\n").unwrap();
    fs::create_dir_all(host.dir.join("units")).unwrap();
    let r = host.uninstall_with(false, None, "PURGE=1");
    assert_eq!(r.status, 3, "{r:#?}");
    let unit = fs::read_to_string(host.dir.join("units/northnarrow-uninstall.service")).unwrap();
    assert!(unit.contains("--yes --at-boot --purge"), "{unit}");
    // an agent that answers: the old behaviour (no key: nothing disabled)
    let host = Host::new("uninstall-answers", &both, true, true);
    let r = host.uninstall(false, None);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        !r.calls.iter().any(|c| c.starts_with("systemctl disable")),
        "{r:#?}"
    );
    assert!(
        !host
            .dir
            .join("units/northnarrow-uninstall.service")
            .exists()
    );
}

/// Named (lot 341): the boot-time run removes its own one-shot and copy at
/// its end, and waits for no LSM program (none of ours can be loaded: the
/// units were disabled before the boot).
#[test]
fn the_boot_time_uninstall_removes_itself() {
    let text = read("deploy/uninstall.sh");
    let end = &text[text.rfind("# ── 5. config + state").unwrap()..];
    assert!(
        end.contains("if (( AT_BOOT )); then\n    finish_done\nfi"),
        "{end}"
    );
    assert!(text.contains("elif (( AT_BOOT )); then"));
    let dir = case_dir("uninstall-finish-done");
    fs::create_dir_all(dir.join("units")).unwrap();
    fs::create_dir_all(dir.join("finish")).unwrap();
    fs::write(dir.join("units/northnarrow-uninstall.service"), "x").unwrap();
    fs::write(dir.join("finish/uninstall.sh"), "x").unwrap();
    let stub = dir.join("stub");
    fs::create_dir_all(&stub).unwrap();
    write_exec(
        &stub.join("systemctl"),
        r#"echo "systemctl $*" >> "$NN_TEST_DIR/calls""#,
    );
    let script = format!(
        "set -euo pipefail\nT='{t}'\nUNIT_DIR=$T/units; FINISH_DIR=$T/finish; FINISH_UNIT=northnarrow-uninstall.service\n{}\nfinish_done\n",
        block("deploy/uninstall.sh", "finish_at_boot"),
        t = dir.display()
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .env(
            "PATH",
            format!(
                "{}:{}",
                stub.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("NN_TEST_DIR", &dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!dir.join("units/northnarrow-uninstall.service").exists());
    assert!(!dir.join("finish").exists());
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(
        calls.contains("systemctl disable northnarrow-uninstall.service"),
        "{calls}"
    );
}

/// `bpf_loader_allow` from install.sh in `dir` with `vars` set, then `body`:
/// (status, stdout, stderr).
fn bpf_loader_allow(dir: &Path, vars: &str, body: &str) -> (i32, String, String) {
    let script = format!(
        "set -euo pipefail\nBPF_TOOL_PATH='{tools}'; BCC_TOOL_GLOBS='{bcc}/*-bpfcc'\n{vars}\n{}\n{body}\n",
        block("deploy/install.sh", "bpf_loader_allow"),
        tools = dir.join("tools").display(),
        bcc = dir.join("bcc").display(),
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .output()
        .expect("bash runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// Named (lot 341, the review of #550 F2): `--allow-bpf-tools` names this
/// host's bpftrace and the interpreter BCC's tools run under (an absolute
/// shebang or `env`'s), each once; a host with neither names nothing.
#[test]
fn allow_bpf_tools_names_bpftrace_and_the_bcc_interpreter() {
    let dir = case_dir("bpf-tools-loaders");
    let (status, out, _) = bpf_loader_allow(&dir, "", "bpf_tool_loaders");
    assert_eq!((status, out.as_str()), (0, ""), "nothing on the host");
    fs::create_dir_all(dir.join("tools")).unwrap();
    fs::create_dir_all(dir.join("bcc")).unwrap();
    write_exec(&dir.join("tools/bpftrace"), "exit 0");
    write_exec(&dir.join("tools/python3"), "exit 0");
    write_exec(&dir.join("bcc/opensnoop-bpfcc"), "exit 0");
    // a BCC tool through env
    fs::write(
        dir.join("bcc/opensnoop-bpfcc"),
        "#!/usr/bin/env python3\nimport bcc\n",
    )
    .unwrap();
    let (status, out, err) = bpf_loader_allow(&dir, "", "bpf_tool_loaders");
    assert_eq!(status, 0, "{err}");
    let tools = dir.join("tools");
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            tools.join("bpftrace").display().to_string(),
            tools.join("python3").display().to_string()
        ]
    );
    // an absolute shebang, an interpreter that is not there
    let python = dir.join("tools/python3.12");
    write_exec(&python, "exit 0");
    fs::write(
        dir.join("bcc/opensnoop-bpfcc"),
        format!("#!{} -E\n", python.display()),
    )
    .unwrap();
    let (_, out, _) = bpf_loader_allow(&dir, "", "bpf_tool_loaders");
    assert!(out.contains(&format!("{}\n", python.display())), "{out}");
    fs::write(dir.join("bcc/opensnoop-bpfcc"), "#!/nonexistent/python9\n").unwrap();
    let (_, out, _) = bpf_loader_allow(&dir, "", "bpf_tool_loaders");
    assert_eq!(out.lines().count(), 1, "bpftrace only: {out}");
    // a path a line refuses
    for bad in [
        "relative/bpftrace",
        "/usr/../bin/sh",
        "/usr/./bin/sh",
        "/a b",
        "/nonexistent",
    ] {
        let (status, _, _) = bpf_loader_allow(&dir, "", &format!("bpf_loader_path_ok '{bad}'"));
        assert_ne!(status, 0, "{bad}");
    }
    let (status, _, _) = bpf_loader_allow(&dir, "", "bpf_loader_path_ok /bin/sh");
    assert_eq!(status, 0);
}

/// Named (lot 341, the review of #550 F2): the policy signed keeps the
/// policy in force and adds one line for each loader it does not name yet,
/// with the tracing types; a line already there with them is kept as it is
/// (lot 345: one that lacks some is widened — the next test).
#[test]
fn allow_bpf_tools_adds_lines_to_the_policy_in_force() {
    let dir = case_dir("bpf-tools-policy");
    let current = dir.join("rule-policy.local");
    fs::write(
        &current,
        "audit R011\nbpf-loader-allow /usr/bin/bpftrace kprobe,tracepoint,perf_event,raw_tracepoint,tracing\n",
    )
    .unwrap();
    let (status, out, err) = bpf_loader_allow(
        &dir,
        "",
        &format!(
            "bpf_loader_policy '{}' <<< $'/usr/bin/bpftrace\\n/usr/bin/python3.12'\necho \"allowed=${{BPF_ALLOWED[*]}}\"",
            current.display()
        ),
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        out,
        "audit R011\nbpf-loader-allow /usr/bin/bpftrace kprobe,tracepoint,perf_event,raw_tracepoint,tracing\n\
         bpf-loader-allow /usr/bin/python3.12 kprobe,tracepoint,perf_event,raw_tracepoint,tracing\n\
         allowed=/usr/bin/bpftrace (already in the policy) /usr/bin/python3.12\n"
    );
    // no key to sign with: nothing applied, nothing claimed, the lines
    // and the command said
    let (status, out, err) = bpf_loader_allow(
        &dir,
        &format!(
            "ETC_DIR='{}'; BIN_DIR=/nonexistent; ALLOW_BPF_TOOLS=0; ALLOW_BPF_LOADERS=(/bin/sh)",
            dir.display()
        ),
        "apply_bpf_loader_allow ''\necho \"allowed=${BPF_ALLOWED[*]-}\"",
    );
    assert_eq!(status, 0, "{err}");
    assert!(err.contains("no config-manage key"), "{err}");
    assert!(err.contains("bpf-loader-allow /bin/sh kprobe,"), "{err}");
    assert!(err.contains("sudo nn-admin policy set --file"), "{err}");
    assert!(out.ends_with("allowed=\n"), "{out}");
    // no policy in force: the lines alone
    let (_, out, _) = bpf_loader_allow(
        &dir,
        "",
        "bpf_loader_policy /nonexistent <<< /usr/bin/bpftrace",
    );
    assert_eq!(
        out,
        "bpf-loader-allow /usr/bin/bpftrace kprobe,tracepoint,perf_event,raw_tracepoint,tracing\n"
    );
}

/// Named (lot 345; the re-check of #550, N4): a policy in force whose last
/// line has no newline gets one before the lines added (they were glued to
/// it: `…R011bpf-loader-allow …`, and the agent refused the whole policy);
/// a line of a loader that lacks some tracing types is widened to them —
/// its own kept, its comment too — and the summary says so (it said
/// "already in the policy" while those types stayed refused).
#[test]
fn allow_bpf_tools_widens_a_narrower_line_and_mends_a_missing_newline() {
    let dir = case_dir("bpf-tools-edges");
    let current = dir.join("rule-policy.local");
    fs::write(
        &current,
        "bpf-loader-allow /usr/bin/bpftrace kprobe,tracing   # the SRE's tracing\naudit R011",
    )
    .unwrap();
    let (status, out, err) = bpf_loader_allow(
        &dir,
        "",
        &format!(
            "bpf_loader_policy '{}' <<< $'/usr/bin/bpftrace\\n/usr/bin/python3.12'\necho \"allowed=${{BPF_ALLOWED[*]}}\"",
            current.display()
        ),
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        out,
        "bpf-loader-allow /usr/bin/bpftrace kprobe,tracing,tracepoint,perf_event,raw_tracepoint # the SRE's tracing\n\
         audit R011\n\
         bpf-loader-allow /usr/bin/python3.12 kprobe,tracepoint,perf_event,raw_tracepoint,tracing\n\
         allowed=/usr/bin/bpftrace (widened: +tracepoint,perf_event,raw_tracepoint) /usr/bin/python3.12\n"
    );
    // a line of another loader, and one of a type past the tools', untouched
    fs::write(
        &current,
        "bpf-loader-allow /usr/bin/falco lsm\nbpf-loader-allow /usr/bin/bpftrace kprobe,tracepoint,perf_event,raw_tracepoint,tracing,ext",
    )
    .unwrap();
    let (_, out, _) = bpf_loader_allow(
        &dir,
        "",
        &format!(
            "bpf_loader_policy '{}' <<< /usr/bin/bpftrace\necho \"allowed=${{BPF_ALLOWED[*]}}\"",
            current.display()
        ),
    );
    assert_eq!(
        out,
        "bpf-loader-allow /usr/bin/falco lsm\n\
         bpf-loader-allow /usr/bin/bpftrace kprobe,tracepoint,perf_event,raw_tracepoint,tracing,ext\n\
         allowed=/usr/bin/bpftrace (already in the policy)\n"
    );
}

/// Named (lot 345; the re-check of #550, N3b): the lines are signed over
/// the policy on disk only when it is the verified policy in force — a
/// `rule-policy.local` that `nn-admin config overlay status` says is NOT
/// LOADED (an unsigned edit on a kept configuration) is not signed with the
/// install's key: nothing is applied, nothing claimed, the operator told.
#[test]
fn allow_bpf_tools_signs_nothing_over_an_unverified_policy() {
    let dir = case_dir("bpf-tools-unverified");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(dir.join("rule-policy.local"), "audit R011\n").unwrap();
    fs::write(dir.join("key"), "k").unwrap();
    let admin = |status_line: &str| {
        write_exec(
            &bin.join("nn-admin"),
            &format!(
                "echo \"$*\" >> '{calls}'\n[ \"$1 $2 $3\" = 'config overlay status' ] && printf '%s\\n' 'exec-allow               absent' '{status_line}'\nexit 0",
                calls = dir.join("calls").display()
            ),
        )
    };
    let vars = format!(
        "ETC_DIR='{}'; BIN_DIR='{}'; ALLOW_BPF_TOOLS=0; ALLOW_BPF_LOADERS=(/bin/sh)",
        dir.display(),
        bin.display()
    );
    let body = format!(
        "apply_bpf_loader_allow '{}'\necho \"allowed=${{BPF_ALLOWED[*]-}}\"",
        dir.join("key").display()
    );
    admin("rule-policy              NOT LOADED at the next start: signature does not verify");
    let (status, out, err) = bpf_loader_allow(&dir, &vars, &body);
    assert_eq!(status, 0, "{err}");
    assert!(err.contains("is not the verified policy in force"), "{err}");
    assert!(out.ends_with("allowed=\n"), "{out}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(!calls.contains("policy set"), "{calls}");
    // the verified policy: signed over it
    fs::remove_file(dir.join("calls")).unwrap();
    admin("rule-policy              signed (ts 1700000000, keys ab12)");
    let (status, out, err) = bpf_loader_allow(&dir, &vars, &body);
    assert_eq!(status, 0, "{err}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(calls.contains("policy set --file"), "{calls}");
    assert!(out.ends_with("allowed=/bin/sh\n"), "{out}");
    // no policy on disk: nothing to verify, the lines alone
    fs::remove_file(dir.join("rule-policy.local")).unwrap();
    fs::remove_file(dir.join("calls")).unwrap();
    admin("rule-policy              NOT LOADED at the next start: anything");
    let (_, out, _) = bpf_loader_allow(&dir, &vars, &body);
    assert!(out.ends_with("allowed=/bin/sh\n"), "{out}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(!calls.contains("config overlay status"), "{calls}");
}

/// Named (the review of #553, F5): a hand-made `bpf-loader-allow` line in
/// the policy in force that opens `lsm`, `struct_ops` or `ext` (a program
/// of those types blinds or starves the agent: the content judge reads no
/// return value) is not signed by install.sh with its own lines — it says
/// so and signs nothing; a line of the tracing types is signed as before.
#[test]
fn allow_bpf_tools_signs_no_hand_made_line_that_opens_lsm_struct_ops_or_ext() {
    let dir = case_dir("bpf-tools-wide-line");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(dir.join("key"), "k").unwrap();
    write_exec(
        &bin.join("nn-admin"),
        &format!(
            "echo \"$*\" >> '{calls}'\n[ \"$1 $2 $3\" = 'config overlay status' ] && printf '%s\\n' 'rule-policy              signed (ts 1700000000, keys ab12)'\nexit 0",
            calls = dir.join("calls").display()
        ),
    );
    let vars = format!(
        "ETC_DIR='{}'; BIN_DIR='{}'; ALLOW_BPF_TOOLS=0; ALLOW_BPF_LOADERS=(/bin/sh)",
        dir.display(),
        bin.display()
    );
    let body = format!(
        "apply_bpf_loader_allow '{}'\necho \"allowed=${{BPF_ALLOWED[*]-}}\"",
        dir.join("key").display()
    );
    for line in [
        "bpf-loader-allow /usr/bin/falco lsm",
        "bpf-loader-allow /usr/bin/scx_rusty kprobe,struct_ops",
        "bpf-loader-allow /opt/x/loader ext,tracing   # the operator's",
    ] {
        fs::write(
            dir.join("rule-policy.local"),
            format!("audit R011\n{line}\n"),
        )
        .unwrap();
        let _ = fs::remove_file(dir.join("calls"));
        let (status, out, err) = bpf_loader_allow(&dir, &vars, &body);
        assert_eq!(status, 0, "{err}");
        assert!(
            err.contains("opening lsm, struct_ops or ext"),
            "{line}: {err}"
        );
        assert!(
            err.contains(line.split_whitespace().nth(1).unwrap()),
            "{err}"
        );
        assert!(out.ends_with("allowed=\n"), "{line}: {out}");
        let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
        assert!(!calls.contains("policy set"), "{line}: {calls}");
    }
    // the tracing types only: signed as before (a word that merely
    // contains a type's name is not that type)
    fs::write(
        dir.join("rule-policy.local"),
        "audit R011\nbpf-loader-allow /usr/bin/bpftrace kprobe,tracing,tracepoint\n",
    )
    .unwrap();
    let _ = fs::remove_file(dir.join("calls"));
    let (status, out, err) = bpf_loader_allow(&dir, &vars, &body);
    assert_eq!(status, 0, "{err}");
    assert!(out.ends_with("allowed=/bin/sh\n"), "{out}");
    assert!(
        fs::read_to_string(dir.join("calls"))
            .unwrap()
            .contains("policy set --file")
    );
}

/// Named (lot 345; the re-check of #550, point 1 and N5): `--help` and the
/// summary say the risk of `--allow-bpf-tools` — BCC's line is the Python
/// interpreter's, so any root Python script may load tracing BPF, which
/// reads every process's memory — and what stays refused; a script named
/// by `--allow-bpf-loader` is warned about (the kernel sees its
/// interpreter).
#[test]
fn the_risk_of_allow_bpf_tools_is_said_in_help_and_summary() {
    let out = Command::new("bash")
        .arg(repo_root().join("deploy/install.sh"))
        .arg("--help")
        .output()
        .expect("bash runs");
    let help = String::from_utf8_lossy(&out.stdout);
    for want in [
        "RISK: the kernel knows a loader by",
        "ANY root",
        "script run by python3",
        "read the memory of every process, the agent's",
        "fmod_ret programs and any program that",
        "bpf_send_signal, bpf_probe_write_user or bpf_override_return",
        "A script (#!) is",
    ] {
        assert!(help.contains(want), "{want:?} not in --help:\n{help}");
    }
    let s = install_summary(
        "summary-bpf-risk",
        "PROFILE_RECORDED=alpha; STARTED_NOW=1; MODE=full; BPF_ALLOWED=(/usr/bin/python3.12)",
        false,
    );
    for want in [
        "bpf tools : allowed for /usr/bin/python3.12",
        "(for python3: ANY root",
        "Python script), which read every process's memory, the agent's included.",
        "fmod_ret, bpf_send_signal,",
        "bpf_probe_write_user, bpf_override_return) stay refused",
        "Remove the lines on a",
    ] {
        assert!(s.contains(want), "{want:?} not in:\n{s}");
    }
    let dir = case_dir("bpf-loader-script");
    let script = dir.join("tool.py");
    write_exec(&script, "import bcc");
    fs::write(&script, "#!/usr/bin/python3 -u\nimport bcc\n").unwrap();
    let (status, _, err) = bpf_loader_allow(
        &dir,
        "",
        &format!("bpf_loader_script_warning '{}'", script.display()),
    );
    assert_eq!(status, 0);
    assert!(
        err.contains("is a script: the kernel sees its interpreter"),
        "{err}"
    );
    assert!(err.contains("(/usr/bin/python3 -u)"), "{err}");
    let (_, _, err) = bpf_loader_allow(&dir, "", "bpf_loader_script_warning /bin/sh");
    assert!(err.is_empty(), "{err}");
}

/// Named (lot 341, the review of #550 F2): a fresh alpha install with
/// `--allow-bpf-tools` signs the lines through the agent it started, with
/// the install's key, and says so; without the flag the summary says the
/// tools are refused; the flag where no agent is started is refused before
/// anything changes; a path `--allow-bpf-loader` cannot take too.
#[test]
fn a_fresh_install_with_allow_bpf_tools_signs_the_loader_lines() {
    let lab = Lab::new("fresh-bpf-tools");
    fs::create_dir_all(lab.root.join("tools")).unwrap();
    write_exec(&lab.root.join("tools/bpftrace"), "exit 0");
    let r = lab.install_as("old", &["--source-tree", "--allow-bpf-tools"]);
    assert_eq!(r.status, 0, "{r:#?}");
    let bpftrace = lab.root.join("tools/bpftrace");
    let policy = fs::read_to_string(lab.root.join("policy-set")).expect("policy set");
    assert_eq!(
        policy,
        format!(
            "bpf-loader-allow {} kprobe,tracepoint,perf_event,raw_tracepoint,tracing\n",
            bpftrace.display()
        )
    );
    let key = fs::read_to_string(lab.root.join("policy-key")).unwrap();
    assert_eq!(key.trim(), lab.root.join("admin.key").display().to_string());
    let set = r.index("nn-admin policy").expect("policy set called");
    let started = r
        .index("systemctl enable --now northnarrow-watchdog.service")
        .unwrap();
    assert!(started < set, "after the start: {:?}", r.calls);
    assert!(
        r.stdout
            .contains(&format!("bpf tools : allowed for {}", bpftrace.display())),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("self-protection stay enforced"),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains("still protects itself"), "{}", r.stdout);

    // without the flag: nothing signed, the summary says refused
    let lab = Lab::new("fresh-bpf-tools-none");
    let r = lab.install_as("old", &["--source-tree"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(!lab.root.join("policy-set").exists());
    assert!(r.index("nn-admin policy").is_none(), "{:?}", r.calls);
    assert!(
        r.stdout.contains("bpf tools : refused (bpftrace, BCC)"),
        "{}",
        r.stdout
    );

    // where this run starts no agent: refused, nothing changed
    let lab = Lab::new("fresh-bpf-tools-no-enable");
    let r = lab.install("old", &["--source-tree", "--allow-bpf-tools"]);
    assert_eq!(r.status, 2, "{r:#?}");
    assert!(r.stderr.contains("Nothing was changed"), "{r:#?}");
    assert!(!lab.installed());
    let r = lab.install_as(
        "old",
        &["--source-tree", "--allow-bpf-loader", "/usr/../bin/sh"],
    );
    assert_eq!(r.status, 2, "{r:#?}");
    assert!(
        r.stderr.contains("--allow-bpf-loader '/usr/../bin/sh'"),
        "{r:#?}"
    );
    assert!(!lab.installed());

    // an agent that refuses the lines: a warning, the install stands
    let lab = Lab::new("fresh-bpf-tools-refused");
    fs::write(lab.root.join("policy-refuse"), "").unwrap();
    let r = lab.install_as("old", &["--source-tree", "--allow-bpf-loader", "/bin/sh"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        r.stderr
            .contains("the agent refused the bpf-loader-allow lines"),
        "{r:#?}"
    );
    assert!(r.stdout.contains("bpf tools : refused"), "{}", r.stdout);
}

/// Lot 350 (F2-5): `stop_slice` of uninstall.sh with a stub `systemctl`
/// (the slice's `ActiveState` is `state`, its stop exits `stop_rc`) and the
/// `system.control` parents in the case's directory: `empty` (made empty),
/// `full` (holding a drop-in of another unit) and `absent`. The calls made,
/// the script's output. Lot 351: the slice's cgroup is the case's `slice`
/// (no containment scope in it: [`stop_slice_with`]).
fn stop_slice(case: &str, state: &str, stop_rc: u8) -> (String, String, PathBuf) {
    stop_slice_with(case, state, stop_rc, |_| {})
}

/// [`stop_slice`], the case's directory prepared by `setup` first (lot 351:
/// the containment scopes under `slice/`), the agent's containment record
/// `{"pid":4242,…}`.
fn stop_slice_with(
    case: &str,
    state: &str,
    stop_rc: u8,
    setup: impl FnOnce(&Path),
) -> (String, String, PathBuf) {
    let dir = case_dir(case);
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(dir.join("empty")).unwrap();
    fs::create_dir_all(dir.join("full/other.service.d")).unwrap();
    fs::create_dir_all(dir.join("slice")).unwrap();
    setup(&dir);
    let calls = dir.join("calls");
    write_exec(
        &bin.join("systemctl"),
        &format!(
            "echo \"$*\" >> '{calls}'\ncase \"$*\" in\n  'show -p ActiveState --value northnarrow.slice') echo '{state}' ;;\n  'stop northnarrow.slice') exit {stop_rc} ;;\nesac\nexit 0",
            calls = calls.display()
        ),
    );
    let script = format!(
        "set -euo pipefail\nlog() {{ echo \"uninstall.sh: $*\"; }}\nSYSTEM_CONTROL_DIRS=(\"$1/empty\" \"$1/full\" \"$1/absent\")\nSLICE_CGROUP=\"$1/slice\"\nPROC_ROOT=\"$1/proc\"\nCONTAINMENT_RECORD='[{{\"pid\":4242,\"scope\":\"throttled\",\"origin\":\"/system.slice/app.service\"}}]'\n{}\nstop_slice\necho done\n",
        block("deploy/uninstall.sh", "stop_slice")
    );
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .env("PATH", path)
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(stdout.ends_with("done\n"), "{stdout}");
    (fs::read_to_string(&calls).unwrap_or_default(), stdout, dir)
}

/// Lot 350 (named, F2-5): after `uninstall.sh --purge`, `northnarrow.slice`
/// stayed loaded and active until the next boot (its file removed, never
/// stopped), and the empty `/run/systemd/system.control` the agent's unit
/// had made stayed in /run. The slice is stopped once its file is gone and
/// the units are stopped (after the reload: its `RefuseManualStop=` went
/// with the file), and forgotten; a slice that does not stop is said and
/// does not fail the uninstall. Only an EMPTY `system.control` directory is
/// removed. The order in the script: the slice's file, the reload, then the
/// stop.
#[test]
fn uninstall_stops_the_slice_and_removes_the_empty_system_control_dirs() {
    let (calls, out, dir) = stop_slice("stop-slice-active", "active", 0);
    assert!(calls.contains("stop northnarrow.slice"), "{calls}");
    assert!(calls.contains("reset-failed northnarrow.slice"), "{calls}");
    assert!(out.contains("stopped northnarrow.slice"), "{out}");
    assert!(
        !dir.join("empty").exists(),
        "an empty system.control dir goes"
    );
    assert!(
        dir.join("full/other.service.d").is_dir(),
        "a dir that holds anything stays"
    );
    assert!(out.contains("removed the empty"), "{out}");

    // already inactive (a slice another boot never started): not stopped
    let (calls, out, _) = stop_slice("stop-slice-inactive", "inactive", 0);
    assert!(!calls.contains("stop northnarrow.slice"), "{calls}");
    assert!(!out.contains("stopped"), "{out}");

    // a stop that fails is said, the uninstall goes on
    let (calls, out, _) = stop_slice("stop-slice-refused", "active", 1);
    assert!(calls.contains("stop northnarrow.slice"), "{calls}");
    assert!(out.contains("did not stop (active)"), "{out}");

    let text = read("deploy/uninstall.sh");
    let file = text
        .find("rm -f \"$UNIT_DIR/northnarrow.slice\"")
        .expect("the slice's file is removed");
    let reload = file
        + text[file..]
            .find("systemctl daemon-reload")
            .expect("a reload");
    let stop = text.find("\nstop_slice\n").expect("stop_slice is run");
    assert!(
        file < reload && reload < stop,
        "file, reload, then the stop"
    );
    assert!(
        stop < text.find("# ── 5. config + state").unwrap(),
        "with or without --purge"
    );
}

/// Lot 351 (named, the review of #559, F3): the agent's containment lives
/// under the slice — `blocked.scope`, `throttled.scope`, cgroups the agent
/// makes itself (no units) — and nothing in uninstall.sh looked at them: the
/// guide said "nothing else runs in it". Each empty one is removed before
/// the stop. One that holds a process the agent contained stays, its
/// processes and the agent's record of where they came from said; the
/// slice is then not stopped, and nothing is killed or moved.
#[test]
fn uninstall_removes_the_empty_containment_scopes_and_says_the_held_ones() {
    let (calls, out, dir) = stop_slice_with("stop-slice-scopes-empty", "active", 0, |d| {
        fs::create_dir_all(d.join("slice/blocked.scope")).unwrap();
        fs::create_dir_all(d.join("slice/throttled.scope")).unwrap();
    });
    assert!(!dir.join("slice/blocked.scope").exists(), "{out}");
    assert!(!dir.join("slice/throttled.scope").exists(), "{out}");
    assert!(
        out.contains("removed the empty") && out.contains("blocked.scope"),
        "{out}"
    );
    assert!(calls.contains("stop northnarrow.slice"), "{calls}");
    assert!(!out.contains("containment record"), "{out}");

    let (calls, out, dir) = stop_slice_with("stop-slice-scopes-held", "active", 0, |d| {
        fs::create_dir_all(d.join("slice/blocked.scope")).unwrap();
        // a scope that holds processes is no empty directory
        fs::create_dir_all(d.join("slice/throttled.scope")).unwrap();
        fs::write(d.join("slice/throttled.scope/cgroup.procs"), "4242\n4243\n").unwrap();
    });
    assert!(
        !dir.join("slice/blocked.scope").exists(),
        "the empty one goes"
    );
    assert!(
        dir.join("slice/throttled.scope/cgroup.procs").is_file(),
        "the held one stays"
    );
    assert!(out.contains("(pids: 4242 4243 )"), "{out}");
    assert!(out.contains("not killed nor released"), "{out}");
    assert!(
        out.contains("/system.slice/app.service"),
        "the record: {out}"
    );
    assert!(out.contains("not stopped while they are in it"), "{out}");
    assert!(!calls.contains("stop northnarrow.slice"), "{calls}");
    assert!(
        !dir.join("empty").exists(),
        "the empty system.control still goes"
    );
    // it moves no process and signals none: its one write into a cgroup is
    // the thaw of a kill cgroup (the review of #560, D)
    let block = block("deploy/uninstall.sh", "stop_slice");
    let code: Vec<&str> = block
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with('#'))
        .collect();
    let writes: Vec<&&str> = code
        .iter()
        .filter(|l| l.contains("> \"$") || l.contains(">> ") || l.contains("tee "))
        .collect();
    assert_eq!(
        writes,
        [&"if echo 0 > \"$k/cgroup.freeze\" 2>/dev/null; then"],
        "{block}"
    );
    assert!(
        !block.contains("cgroup.kill") && !block.contains("cgroup.threads"),
        "{block}"
    );
    assert!(
        !code.iter().any(|l| l.contains("cgroup.procs")
            && l.contains('>')
            && !l.contains("< \"$k/cgroup.procs\"")),
        "{block}"
    );
    assert!(
        !code
            .iter()
            .any(|l| l.starts_with("kill ") || l.contains("| xargs")),
        "{block}"
    );
    assert!(!calls.contains("kill"), "{calls}");
    // the record is read before /run/northnarrow goes
    let text = read("deploy/uninstall.sh");
    let rec = text
        .find("CONTAINMENT_RECORD=$(")
        .expect("the record is read");
    assert!(rec < text.find("rm -rf \"$RUN_DIR\"").unwrap());
}

/// The review of #560 (named, D): an agent stopped in the middle of a kill
/// leaves its kill cgroup (`blocked.scope/neutralize-*`), the tree in it
/// frozen; only the agent's next start finished such a kill. The uninstall
/// said "holds processes the agent contained (pids: ?)" (the scope's own
/// `cgroup.procs` is empty) and left them frozen until the next boot. The
/// empty kill cgroup is removed, the held one thawed, and its processes named
/// by pid and command — printable characters only (a process writes its own
/// command line) — with the scope's own.
#[test]
fn uninstall_thaws_and_names_an_unfinished_kill_s_processes() {
    let (calls, out, dir) = stop_slice_with("stop-slice-kill-cgroups", "active", 0, |d| {
        let k = d.join("slice/blocked.scope/neutralize-7");
        fs::create_dir_all(&k).unwrap();
        fs::write(k.join("cgroup.procs"), "5151\n5152\n").unwrap();
        fs::write(k.join("cgroup.freeze"), "1\n").unwrap();
        fs::create_dir_all(d.join("slice/blocked.scope/neutralize-8")).unwrap();
        fs::create_dir_all(d.join("slice/throttled.scope")).unwrap();
        fs::write(d.join("slice/throttled.scope/cgroup.procs"), "4242\n").unwrap();
        for (pid, cmdline, comm) in [
            ("5151", &b"/tmp/x\0--evil\0\x1b]0;owned\x07\0"[..], "x"),
            ("5152", b"", "kworker"),
            ("4242", b"/usr/bin/app\0-c\0", "app"),
        ] {
            fs::create_dir_all(d.join("proc").join(pid)).unwrap();
            fs::write(d.join("proc").join(pid).join("cmdline"), cmdline).unwrap();
            fs::write(d.join("proc").join(pid).join("comm"), format!("{comm}\n")).unwrap();
        }
    });
    assert!(
        !dir.join("slice/blocked.scope/neutralize-8").exists(),
        "the empty kill cgroup goes: {out}"
    );
    assert_eq!(
        fs::read_to_string(dir.join("slice/blocked.scope/neutralize-7/cgroup.freeze")).unwrap(),
        "0\n",
        "thawed: {out}"
    );
    assert!(out.contains("thawed (they run again, unwatched)"), "{out}");
    assert!(out.contains("(pids: 5151 5152 )"), "the real pids: {out}");
    assert!(!out.contains("pids: ?"), "{out}");
    assert!(
        out.contains(
            "pid 5151 in blocked.scope (a kill the agent did not finish): /tmp/x --evil ]0;owned\n"
        ),
        "{out}"
    );
    assert!(!out.contains('\x1b') && !out.contains('\x07'), "{out:?}");
    assert!(
        out.contains("pid 5152 in blocked.scope (a kill the agent did not finish): kworker\n"),
        "{out}"
    );
    assert!(
        out.contains("pid 4242 in throttled.scope: /usr/bin/app -c\n"),
        "{out}"
    );
    assert!(!calls.contains("stop northnarrow.slice"), "{calls}");
    // a pid that has exited since is said so; a thaw refused (its
    // cgroup.freeze not writable: as a user, not as root) is said, and the
    // processes said still frozen
    let (_, out, dir) = stop_slice_with("stop-slice-kill-gone", "active", 0, |d| {
        let k = d.join("slice/blocked.scope/neutralize-9");
        fs::create_dir_all(&k).unwrap();
        fs::write(k.join("cgroup.procs"), "6161\n").unwrap();
        fs::write(k.join("cgroup.freeze"), "1\n").unwrap();
        let mut ro = fs::metadata(k.join("cgroup.freeze")).unwrap().permissions();
        ro.set_readonly(true);
        fs::set_permissions(k.join("cgroup.freeze"), ro).unwrap();
    });
    assert!(out.contains("pid 6161 in blocked.scope"), "{out}");
    assert!(out.contains(": exited"), "{out}");
    let freeze = dir.join("slice/blocked.scope/neutralize-9/cgroup.freeze");
    if fs::read_to_string(&freeze).unwrap() == "1\n" {
        assert!(out.contains("the thaw was refused: still frozen"), "{out}");
        assert!(
            out.contains("did not finish, still FROZEN): exited"),
            "{out}"
        );
    }
    let mut rw = fs::metadata(&freeze).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    rw.set_readonly(false);
    fs::set_permissions(&freeze, rw).unwrap();
}

/// `contained_report` of uninstall.sh with `CONTAINED_LEFT` = `left` and
/// `PACKAGE` = `package`: its exit status and output.
fn contained_report(left: &[&str], package: bool) -> (Option<i32>, String) {
    let items: Vec<String> = left.iter().map(|l| format!("'{l}'")).collect();
    let script = format!(
        "set -euo pipefail\nPACKAGE={}\nCONTAINED_LEFT=({})\n{}\ncontained_report\necho done\n",
        u8::from(package),
        items.join(" "),
        block("deploy/uninstall.sh", "contained_report")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .output()
        .expect("bash runs");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

/// The review of #560 (named, E): a containment scope that still held a
/// process ended the uninstall as any other, exit 0, the one line of the
/// log its only trace — and the process, outside any unit and no longer
/// confined, under a slice named northnarrow. The run names them once more
/// at the end and exits 4 (the guide's §3 documents it); a package's hook
/// says them and exits 0. Nothing held: nothing said, 0.
#[test]
fn a_held_containment_scope_ends_the_uninstall_with_exit_4() {
    let left = ["pid 4242 in throttled.scope: /usr/bin/app -c"];
    let (code, out) = contained_report(&left, false);
    assert_eq!(code, Some(4), "{out}");
    assert!(
        out.contains("WARNING: processes the agent contained"),
        "{out}"
    );
    assert!(
        out.contains("  pid 4242 in throttled.scope: /usr/bin/app -c"),
        "{out}"
    );
    assert!(out.contains("outside any unit"), "{out}");
    assert!(!out.contains("done"), "{out}");
    let (code, out) = contained_report(&left, true);
    assert_eq!(code, Some(0), "--package: {out}");
    assert!(out.contains("pid 4242") && out.ends_with("done\n"), "{out}");
    let (code, out) = contained_report(&[], false);
    assert_eq!((code, out.as_str()), (Some(0), "done\n"));
    // the last thing the script does, after the summary; stop_slice fills it
    let text = read("deploy/uninstall.sh");
    assert!(text.trim_end().ends_with("\ncontained_report"), "the end");
    let stop = text.find("\nstop_slice\n").unwrap();
    assert!(text[..stop].contains("CONTAINED_LEFT=()"));
    assert!(text.find("log \"uninstall complete.\"").unwrap() > stop);
    // the guide documents the status
    let guide = read("docs/operator/INSTALL_UPGRADE_UNINSTALL.md");
    assert!(guide.contains("exits **4**"), "the guide's word for exit 4");
}

/// `system_control_dirs` of uninstall.sh with the record `record` (`None`:
/// none): the directories it names.
fn system_control_dirs(case: &str, record: Option<&str>) -> String {
    let dir = case_dir(case);
    if let Some(r) = record {
        fs::write(dir.join("made-dirs"), r).unwrap();
    }
    let script = format!(
        "set -euo pipefail\n{}\nsystem_control_dirs \"$1/made-dirs\" /etc/systemd/system.control /run/systemd/system.control\necho \"${{SYSTEM_CONTROL_DIRS[*]}}\"\n",
        block("deploy/uninstall.sh", "system_control_dirs")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// `record_made_dirs` of install.sh (`upgrade`: `UPGRADE=1`) on the case's
/// `record`, with `present` already there among `a` and `b`: the record's
/// text after it (`None`: no record).
fn record_made_dirs(
    case: &str,
    upgrade: bool,
    record: Option<&str>,
    present: &[&str],
) -> Option<String> {
    let dir = case_dir(case);
    if let Some(r) = record {
        fs::write(dir.join("made-dirs"), r).unwrap();
    }
    for p in present {
        fs::create_dir_all(dir.join(p)).unwrap();
    }
    let script = format!(
        "set -euo pipefail\nUPGRADE={}\n{}\nrecord_made_dirs \"$1/made-dirs\" \"$1/a\" \"$1/b\"\n",
        u8::from(upgrade),
        block("deploy/install.sh", "record_made_dirs")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    fs::read_to_string(dir.join("made-dirs"))
        .ok()
        .map(|t| t.replace(&format!("{}/", dir.display()), ""))
}

/// Lot 351 (named, the review of #559, F5): `/etc/systemd/system.control`
/// was removed whenever it was empty — one the host had before the install
/// too. The first install records the directories its units are about to
/// make (`made-dirs`); the uninstall removes /etc's, empty, only when it is
/// listed — or when there is no record (an install older than lot 351, as
/// before). /run's (this boot's) is removed when empty.
#[test]
fn only_a_system_control_dir_the_install_made_is_removed() {
    // install: the first install lists what the host did not have
    assert_eq!(
        record_made_dirs("made-fresh", false, None, &[]).as_deref(),
        Some("a\nb\n")
    );
    assert_eq!(
        record_made_dirs("made-had-a", false, None, &["a"]).as_deref(),
        Some("b\n")
    );
    assert_eq!(
        record_made_dirs("made-had-both", false, None, &["a", "b"]).as_deref(),
        Some("")
    );
    // an upgrade makes no record; an existing one is kept as it is
    assert_eq!(record_made_dirs("made-upgrade", true, None, &[]), None);
    assert_eq!(
        record_made_dirs("made-kept", false, Some("a\n"), &[]).as_deref(),
        Some("a\n")
    );
    // uninstall
    let both = "/run/systemd/system.control /etc/systemd/system.control";
    assert_eq!(system_control_dirs("scd-none", None), both);
    assert_eq!(
        system_control_dirs("scd-made", Some("/etc/systemd/system.control\n")),
        both
    );
    assert_eq!(
        system_control_dirs("scd-had", Some("")),
        "/run/systemd/system.control"
    );
    assert_eq!(
        system_control_dirs("scd-other", Some("/etc/systemd/system.control.d\n")),
        "/run/systemd/system.control"
    );
    // the install records before the units' first start
    let text = read("deploy/install.sh");
    let rec = text
        .find("\nrecord_made_dirs \"$ETC_DIR/made-dirs\" /etc/systemd/system.control\n")
        .expect("recorded");
    assert!(
        rec < text
            .find("systemctl enable --now northnarrow-agent.service")
            .unwrap()
    );
    let un = read("deploy/uninstall.sh");
    assert!(un.contains("\nsystem_control_dirs \"$ETC_DIR/made-dirs\" /etc/systemd/system.control /run/systemd/system.control\n"));
    assert!(
        !un.contains("SYSTEM_CONTROL_DIRS=(/etc"),
        "no fixed list any more"
    );
}

/// `rm_tree` of uninstall.sh on the case's `paths` (made by `setup` in the
/// case's directory), a stub `mountpoint` answering yes for `mounted`: the
/// script's output.
fn rm_tree(
    case: &str,
    mounted: &str,
    paths: &[&str],
    setup: impl FnOnce(&Path),
) -> (String, PathBuf) {
    let dir = case_dir(case);
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    setup(&dir);
    // as mountpoint(1), which follows a symbolic link: `link` (to the
    // mount point) answers yes too
    write_exec(
        &bin.join("mountpoint"),
        &format!(
            "[ \"$3\" = '{}' ] || [ \"$3\" = '{}' ]",
            dir.join(mounted).display(),
            dir.join("link").display()
        ),
    );
    let script = format!(
        "set -euo pipefail\nlog() {{ echo \"uninstall.sh: $*\"; }}\n{}\nrm_tree {}\necho done\n",
        block("deploy/uninstall.sh", "rm_tree"),
        paths
            .iter()
            .map(|p| format!("\"{}\"", dir.join(p).display()))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .env("PATH", path)
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(stdout.ends_with("done\n"), "{stdout}");
    (stdout, dir)
}

/// Lot 351 (named, the review of #559, F4): `rm -rf` of the journal
/// namespace's runtime directory, on every uninstall, emptied whatever a
/// bind mount at that path showed. Every directory the uninstall removes
/// from systemd's trees goes through `rm_tree`: a mount point is left and
/// said, a tree is removed without crossing into another file system, an
/// absent path is nothing — and no `rm -rf` of such a path is left outside
/// it (the ratchet).
#[test]
fn the_uninstall_removes_no_mount_point_in_systemd_s_trees() {
    let (out, dir) = rm_tree("rm-tree", "mnt", &["tree", "mnt", "absent", "link"], |d| {
        fs::create_dir_all(d.join("tree/a/b")).unwrap();
        fs::create_dir_all(d.join("mnt/keep")).unwrap();
        std::os::unix::fs::symlink(d.join("mnt"), d.join("link")).unwrap();
    });
    // a symbolic link to a mount point is removed (the link, not its target)
    assert!(fs::symlink_metadata(dir.join("link")).is_err(), "{out}");
    assert!(!dir.join("tree").exists(), "{out}");
    assert!(
        dir.join("mnt/keep").is_dir(),
        "a mount point is left: {out}"
    );
    assert!(out.contains("mnt is a mount point: left in place"), "{out}");
    assert!(!out.contains("absent"), "{out}");
    let block = block("deploy/uninstall.sh", "rm_tree");
    assert!(
        block.contains("rm -rf --one-file-system -- \"$d\""),
        "{block}"
    );
    // the ratchet: no plain `rm -rf` of a path in systemd's trees
    let text = read("deploy/uninstall.sh");
    for (n, line) in text.lines().enumerate() {
        let code = line.split(" #").next().unwrap_or(line).trim_start();
        if code.starts_with('#') || !code.contains("rm -rf") || code.contains("--one-file-system") {
            continue;
        }
        for tree in ["systemd", "journal", "DROPIN", "JOURNALD"] {
            assert!(
                !code.contains(tree),
                "uninstall.sh:{}: `rm -rf` of a path in systemd's trees outside rm_tree: {line}",
                n + 1
            );
        }
    }
}

/// Lot 350 (named, F2-5): `uninstall.sh --purge` after an uninstall that
/// kept the state (the guide's two lines, in that order) found no list of
/// the agent's BPF programs (it went with /run/northnarrow), waited for
/// every LSM program on the host — systemd's own (`RestrictFileSystems=`,
/// Debian 13) never detach — and failed after 30 s with the state left. It
/// waits for none when nothing of NorthNarrow could hold one: no pin root
/// and no unit process when the run started, no NorthNarrow process. Any of
/// them, and the wait (and its failure) is as before.
#[test]
fn a_purge_after_a_kept_uninstall_does_not_wait_for_other_products_lsm_programs() {
    const THROUGH_LSM: &str = "# ── 3. immutable flags";
    let setup = |case: &str, pins: bool, exe: &str| {
        let host = Host::new(case, &[], pins, false);
        fs::remove_file(host.dir.join("own-ids")).unwrap();
        fs::write(
            host.dir.join("foreign-lsm"),
            "12: lsm  name restrict_filesy  tag 9f8e7d6c5b4a3210  gpl\n",
        )
        .unwrap();
        let p = host.dir.join("proc/4100");
        fs::create_dir_all(&p).unwrap();
        std::os::unix::fs::symlink(exe, p.join("exe")).unwrap();
        host
    };
    let extra = "PROC_ROOT=$T/proc";

    // the second run of the guide's two lines: nothing of ours is left
    let host = setup("purge-after-keep", false, "/usr/bin/bash");
    let r = host.uninstall_to(false, None, extra, THROUGH_LSM);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        r.stdout.contains("other products' are not waited for"),
        "{r:#?}"
    );

    // a NorthNarrow process runs (its binary removed since): the wait, as before
    let host = setup(
        "purge-after-keep-nn-proc",
        false,
        "/usr/local/bin/northnarrow-agent (deleted)",
    );
    let r = host.uninstall_to(false, None, extra, THROUGH_LSM);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("LSM program(s) still loaded"), "{r:#?}");

    // a pin root when the run started (an agent older than the list): the wait
    let host = setup("purge-after-keep-pins", true, "/usr/bin/bash");
    let r = host.uninstall_to(false, None, extra, THROUGH_LSM);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stdout.contains("waiting for every LSM program"), "{r:#?}");
}

/// Lot 350 (named, F2-5 mini-hunt): `--purge` left `/var/log/northnarrow`
/// (the export's parent install.sh makes) and every uninstall the journal
/// namespace's runtime directory `/run/systemd/journal.northnarrow` (its
/// sockets) until the next boot; the namespace's varlink socket stayed
/// listening. All three go; a `/var/log/northnarrow` holding anything else
/// stays.
#[test]
fn uninstall_removes_the_journal_runtime_dir_and_the_export_parent() {
    let text = read("deploy/uninstall.sh");
    let conf = text
        .find("if [[ -e \"$JOURNALD_NS_CONF\" ]]; then")
        .unwrap();
    let varlink = text
        .find("systemctl stop systemd-journald-varlink@northnarrow.socket")
        .expect("the varlink socket is stopped");
    // lot 351 (F4): through rm_tree (no mount point, one file system)
    let runtime = text
        .find("rm_tree \"$JOURNALD_NS_RUNTIME\"")
        .expect("the runtime dir is removed");
    let purge = text.find("# ── 5. config + state").unwrap();
    assert!(
        conf < varlink && varlink < runtime && runtime < purge,
        "order"
    );
    assert!(
        text.contains(
            "JOURNALD_NS_RUNTIME=${JOURNALD_NS_RUNTIME:-/run/systemd/journal.northnarrow}"
        )
    );
    // the purge's removal of the export's parent, run on a fixture (the
    // export itself removed, as the purge's loop above it does)
    for (case, other, gone) in [
        ("export-parent-empty", false, true),
        ("export-parent-other", true, false),
    ] {
        let dir = case_dir(case);
        fs::create_dir_all(dir.join("log/northnarrow")).unwrap();
        if other {
            fs::write(dir.join("log/northnarrow/other.log"), "x").unwrap();
        }
        let script = format!(
            "set -euo pipefail\nlog() {{ echo \"uninstall.sh: $*\"; }}\nEXPORT_DIR=$1/log/northnarrow/export\n{}\necho done\n",
            block("deploy/uninstall.sh", "export_parent")
        );
        let out = Command::new("bash")
            .arg("-c")
            .arg(script)
            .arg("bash")
            .arg(&dir)
            .output()
            .expect("bash runs");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(!dir.join("log/northnarrow").exists(), gone, "{case}");
    }
}

/// Lot 387 (pre-alpha F3d-4, named): a package refused while it replaced
/// our watchdog left `northnarrow-watchdog.dpkg-new` (its file) and
/// `.dpkg-tmp` (a hard link to our binary) in the binaries' directory, and
/// `--purge` kept both. The purge now removes dpkg's temporaries beside our
/// own paths — by their exact names: another program's, another suffix and
/// a directory of that name stay.
#[test]
fn purge_removes_the_dpkg_leftovers_of_our_own_paths_only() {
    let text = read("deploy/uninstall.sh");
    let purge = text
        .find("if (( PURGE )); then\n    if [[ -f \"$LEGACY_KEY\" ]]")
        .unwrap();
    let call = text[purge..]
        .find("    dpkg_leftovers\nelse\n    kept_report")
        .expect("the purge calls it");
    assert!(call > 0);
    let dir = case_dir("dpkg-leftovers");
    let (bin, units) = (dir.join("bin"), dir.join("units"));
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&units).unwrap();
    fs::write(bin.join("northnarrow-watchdog"), "ours").unwrap();
    fs::write(bin.join("northnarrow-watchdog.dpkg-new"), "theirs").unwrap();
    fs::hard_link(
        bin.join("northnarrow-watchdog"),
        bin.join("northnarrow-watchdog.dpkg-tmp"),
    )
    .unwrap();
    std::os::unix::fs::symlink("/bin/sh", bin.join("northnarrow-agent.dpkg-new")).unwrap();
    fs::write(units.join("northnarrow-agent.service.dpkg-tmp"), "x").unwrap();
    fs::write(dir.join("journald@northnarrow.conf.dpkg-new"), "x").unwrap();
    // not ours, or not dpkg's temporaries, or not a file: kept
    fs::write(bin.join("other-tool.dpkg-new"), "x").unwrap();
    fs::write(bin.join("northnarrow-agent.dpkg-old"), "x").unwrap();
    fs::create_dir_all(bin.join("nn-admin.dpkg-new")).unwrap();
    let script = format!(
        "set -euo pipefail\nlog() {{ echo \"uninstall.sh: $*\"; }}\nBIN_DIR=$1/bin\nUNIT_DIR=$1/units\nJOURNALD_NS_CONF=$1/journald@northnarrow.conf\n{}\ndpkg_leftovers\necho done\n",
        block("deploy/uninstall.sh", "dpkg_leftovers")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .output()
        .expect("bash runs");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    for gone in [
        bin.join("northnarrow-watchdog.dpkg-new"),
        bin.join("northnarrow-watchdog.dpkg-tmp"),
        bin.join("northnarrow-agent.dpkg-new"),
        units.join("northnarrow-agent.service.dpkg-tmp"),
        dir.join("journald@northnarrow.conf.dpkg-new"),
    ] {
        assert!(
            fs::symlink_metadata(&gone).is_err(),
            "{} kept",
            gone.display()
        );
        assert!(stdout.contains(&gone.display().to_string()), "{stdout}");
    }
    for kept in [
        bin.join("northnarrow-watchdog"),
        bin.join("other-tool.dpkg-new"),
        bin.join("northnarrow-agent.dpkg-old"),
        bin.join("nn-admin.dpkg-new"),
    ] {
        assert!(kept.exists(), "{} removed", kept.display());
    }
    // the symlink's target is untouched
    assert!(Path::new("/bin/sh").exists());
}

/// `preload_check` from install.sh on the list `text` (none: `None`) with
/// the libraries `libs` (empty files) under the case's root: (status,
/// stdout, stderr).
fn preload_check(case: &str, libs: &[&str], text: Option<&[u8]>) -> (i32, String, String) {
    let dir = case_dir(case);
    let root = dir.join("root");
    for l in libs {
        let p = root.join(l.trim_start_matches('/'));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"").unwrap();
    }
    let list = dir.join("ld.so.preload");
    if let Some(t) = text {
        fs::write(&list, t).unwrap();
    }
    let script = format!(
        "set -euo pipefail\nHOST_PRELOAD='{}'\nHOST_ROOT='{}'\n{}\npreload_check\n",
        list.display(),
        root.display(),
        block("deploy/install.sh", "preload_check"),
    );
    let out = Command::new("timeout")
        .arg("20")
        .arg("bash")
        .arg("-c")
        .arg(script)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("bash runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// Named (lot 377): a host whose `/etc/ld.so.preload` makes every program
/// load a library cannot run the agent (its start check refuses it), so
/// install.sh refuses it before anything changes — exit 5, the files
/// named, what to do — reading the list as the loader does (a path, a bare
/// name in a system library directory, `$LIB` and `${PLATFORM}`, after a
/// `:`; `#` a comment); a list that is no regular file or is too large is
/// refused too; an absent list says nothing, and an empty or inert one is
/// noted and installed. The cases of antitamper-bpf's
/// `a_preload_list_is_judged_by_the_files_its_names_resolve_to`. And the
/// check runs in a full install's preflight, before anything changes.
#[test]
fn install_refuses_a_loadable_preload_list_and_notes_an_inert_one() {
    let libs = [
        "/usr/lib/x86_64-linux-gnu/libnnlog.so",
        "/opt/v/lib64/libv.so",
        "/opt/v/x86_64/libp.so",
    ];
    let (status, out, err) = preload_check("preload-absent", &libs, None);
    assert_eq!((status, out.as_str(), err.as_str()), (0, "", ""));
    for (i, (text, names)) in [
        (&b""[..], 0),
        (b"  \n\t\n", 0),
        (b"# /opt/v/lib64/libv.so\n", 0),
        (b"/nope/x.so  libmissing.so:/also/no.so\n", 3),
        (b"libv.so # not in a system directory\n", 1),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, out, err) = preload_check(&format!("preload-inert-{i}"), &libs, Some(text));
        assert_eq!(status, 0, "{out} {err}");
        assert!(
            out.contains("NOTE:")
                && out.contains("loads nothing")
                && out.contains(&format!("({names} name(s)")),
            "{}: {out}",
            String::from_utf8_lossy(text)
        );
    }
    for (i, (text, want)) in [
        (
            &b"libnnlog.so\n"[..],
            "/usr/lib/x86_64-linux-gnu/libnnlog.so",
        ),
        (b"/opt/v/$LIB/libv.so", "/opt/v/lib64/libv.so"),
        (b"/opt/v/${PLATFORM}/libp.so # c\n", "/opt/v/x86_64/libp.so"),
        (b"a.so:/opt/v/lib64/libv.so\n", "/opt/v/lib64/libv.so"),
        (b"opt/v/lib64/libv.so\n", "/opt/v/lib64/libv.so"),
        // the mini-hunt's variants: CRLF lines, `${LIB}`
        (b"libnnlog.so\r\n", "/usr/lib/x86_64-linux-gnu/libnnlog.so"),
        (b"/opt/v/${LIB}/libv.so\n", "/opt/v/lib64/libv.so"),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, out, err) = preload_check(&format!("preload-loads-{i}"), &libs, Some(text));
        assert_eq!(status, 5, "{}: {out} {err}", String::from_utf8_lossy(text));
        assert!(
            err.contains("REFUSED")
                && err.contains(&format!("load {want}."))
                && err.contains("refuse to start")
                && err.contains("Nothing was changed"),
            "{}: {err}",
            String::from_utf8_lossy(text)
        );
    }
    // a list that is a symbolic link to one: followed, as the loader opens
    // it; a name that is a dangling link: nothing loads
    let dir = case_dir("preload-linked");
    fs::write(dir.join("vendor.list"), b"/opt/v/lib64/libv.so\n").unwrap();
    std::os::unix::fs::symlink(dir.join("vendor.list"), dir.join("linked")).unwrap();
    let root = case_dir("preload-linked-root");
    fs::create_dir_all(root.join("opt/v/lib64")).unwrap();
    fs::write(root.join("opt/v/lib64/libv.so"), b"").unwrap();
    std::os::unix::fs::symlink("/nonexistent/x.so", root.join("opt/v/dangling.so")).unwrap();
    for (list, want) in [
        (dir.join("linked"), 5),
        (
            {
                fs::write(dir.join("dangling"), b"/opt/v/dangling.so\n").unwrap();
                dir.join("dangling")
            },
            0,
        ),
    ] {
        let script = format!(
            "set -euo pipefail\nHOST_PRELOAD='{}'\nHOST_ROOT='{}'\n{}\npreload_check\n",
            list.display(),
            root.display(),
            block("deploy/install.sh", "preload_check"),
        );
        let out = Command::new("timeout")
            .args(["20", "bash", "-c", &script])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(want), "{}: {out:?}", list.display());
    }
    // a list that is no regular file, or too large: refused, not waited on
    let dir = case_dir("preload-fifo");
    let fifo = dir.join("ld.so.preload");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let script = format!(
        "set -euo pipefail\nHOST_PRELOAD='{}'\n{}\npreload_check\n",
        fifo.display(),
        block("deploy/install.sh", "preload_check"),
    );
    let out = Command::new("timeout")
        .args(["20", "bash", "-c", &script])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(5), "{err}");
    assert!(err.contains("not a regular file"), "{err}");
    let big = vec![b'a'; 64 * 1024 + 1];
    let (status, _, err) = preload_check("preload-big", &libs, Some(&big));
    assert_eq!(status, 5, "{err}");
    assert!(err.contains("larger than 64 KiB"), "{err}");
    // where it runs: a full install's preflight, before any change, its
    // status kept
    let text = read("deploy/install.sh");
    let at = text
        .find("if [[ $MODE == full ]]; then preload_check || exit $?; fi")
        .expect("the preflight's call");
    assert!(at > text.find("\nrequire_nft\n").unwrap());
    assert!(at < text.find("check_system_user \"$WORKER_USER\"").unwrap());
    assert!(
        at < text
            .find("# Lab PR 220: replacing an install is a transaction")
            .unwrap()
    );
    // defined before the main flow calls it
    assert!(text.find("\npreload_check() {").unwrap() < at);
    assert!(text.contains("PRELOAD_EXIT=5"));
}

/// Named (lot 377): the half-install a host with a loadable preload list
/// was left with before install.sh refused it (files installed, units
/// enabled, each start refused by the start's own check — before any BPF;
/// the pin root the unit's pin-lock step made before it is empty, see
/// `uninstall_of_a_half_install_does_not_wait_for_pid_ones_lsm_program`):
/// uninstall.sh needs no window and no key — it starts nothing, opens no
/// window, and disables both units.
#[test]
fn uninstall_of_a_half_install_whose_start_was_refused_needs_no_window() {
    let host = Host::new("uninstall-half-install", &[], false, true);
    for u in ["northnarrow-agent", "northnarrow-watchdog"] {
        fs::write(host.dir.join(format!("state.{u}")), "failed\n").unwrap();
    }
    let r = host.uninstall(false, None);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(r.called(START_AGENT), 0, "{r:#?}");
    assert_eq!(r.called(START_WATCHDOG), 0, "{r:#?}");
    assert!(r.index(GRANT).is_none(), "{r:#?}");
    for u in ["northnarrow-agent", "northnarrow-watchdog"] {
        assert!(
            r.calls
                .iter()
                .any(|c| c.starts_with("systemctl disable") && c.contains(&format!("{u}.service"))),
            "{u} disabled: {r:#?}"
        );
    }
}

/// PID 1's `restrict_filesystems` link as the Debian 13 guest has it
/// (systemd's `RestrictFileSystems=`; the fdinfo of the link's descriptor,
/// from `known_system_prog.rs`), its program id `prog`.
fn pid_one_lsm_link(prog: u32) -> String {
    format!(
        "pos:\t0\nflags:\t02000002\nmnt_id:\t16\nino:\t1063\nlink_type:\ttracing\n\
         link_id:\t2\nprog_tag:\te8932b6bae2b9745\nprog_id:\t{prog}\nattach_type:\t27\n\
         target_obj_id:\t1\ntarget_btf_id:\t55789\n"
    )
}

/// Named (lot 377, the lab of #584 on Debian 13): the half-install's
/// uninstall exited 1 and left everything — binaries, units, state, the
/// accounts, the key. Each refused start had run the agent unit's pin-lock
/// step first (an empty pin root), and no start had loaded anything (no
/// list of the agent's programs): the wait for every LSM program on the
/// host never ended, because PID 1's own (systemd's `RestrictFileSystems=`
/// program) never detaches. Programs PID 1 holds are not waited for now;
/// another product's still are, as before (and fail the run, naming them).
#[test]
fn uninstall_of_a_half_install_does_not_wait_for_pid_ones_lsm_program() {
    const THROUGH_LSM: &str = "# ── 3. immutable flags";
    let setup = |case: &str, pid_one_holds: u32| {
        // no hooks were ever armed: the pin root is not protected
        let host = Host::new(case, &[], false, false);
        fs::create_dir_all(host.dir.join("pins")).unwrap();
        fs::remove_file(host.dir.join("own-ids")).unwrap();
        for u in ["northnarrow-agent", "northnarrow-watchdog"] {
            fs::write(host.dir.join(format!("state.{u}")), "failed\n").unwrap();
        }
        fs::write(
            host.dir.join("foreign-lsm"),
            "21: lsm  name restrict_filesystems  tag e8932b6bae2b9745  gpl\n\
             \tloaded_at 2026-11-20T20:41:00+0000  uid 0\n\
             \txlated 560B  jited 305B  memlock 4096B  map_ids 5\n",
        )
        .unwrap();
        let fdinfo = host.dir.join("proc/1/fdinfo");
        fs::create_dir_all(&fdinfo).unwrap();
        fs::write(
            fdinfo.join("0"),
            "pos:\t0\nflags:\t02000002\nmnt_id:\t25\nino:\t7\n",
        )
        .unwrap();
        fs::write(fdinfo.join("41"), pid_one_lsm_link(pid_one_holds)).unwrap();
        host
    };
    let extra = "PROC_ROOT=$T/proc";

    let host = setup("half-install-pid-one-lsm", 21);
    let r = host.uninstall_to(false, None, extra, THROUGH_LSM);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(r.stdout.contains("but those PID 1 holds"), "{r:#?}");
    assert!(!r.stderr.contains("still loaded"), "{r:#?}");
    assert!(!host.pins_left(), "the empty pin root goes: {r:#?}");
    assert!(r.index(GRANT).is_none(), "{r:#?}");

    // PID 1 holds another program: this one is another product's, waited for
    let host = setup("half-install-other-lsm", 210);
    let r = host.uninstall_to(false, None, extra, THROUGH_LSM);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        r.stderr.contains("1 LSM program(s) still loaded")
            && r.stderr.contains("21: lsm  name restrict_filesystems"),
        "{r:#?}"
    );
}

/// Lot 377: both scripts pick the LSM programs their wait without a list
/// waits for the same way (`lsm_progs_left`): every LSM program's header
/// but those a descriptor of PID 1 names (a program's or a link's
/// `prog_id:`), by the whole id; no other program type; nothing without
/// bpftool's answer. And install.sh's wait for an agent older than the list
/// ends at once when only PID 1's is left.
#[test]
fn both_scripts_leave_out_only_pid_ones_lsm_programs() {
    let a = block("deploy/install.sh", "lsm_progs_left");
    assert_eq!(a, block("deploy/uninstall.sh", "lsm_progs_left"));
    let dir = case_dir("lsm-progs-left");
    let stub = dir.join("stub");
    fs::create_dir_all(&stub).unwrap();
    let fdinfo = dir.join("proc/1/fdinfo");
    fs::create_dir_all(&fdinfo).unwrap();
    // a link to 21 and program descriptors of 120 (not 12) and of 33 (the
    // cgroup program 30 is not PID 1's: listed if the type were not read)
    fs::write(fdinfo.join("41"), pid_one_lsm_link(21)).unwrap();
    fs::write(
        fdinfo.join("42"),
        "pos:\t0\nflags:\t02000002\nprog_type:\t29\nprog_jited:\t1\nprog_tag:\t00\nprog_id:\t120\n",
    )
    .unwrap();
    fs::write(fdinfo.join("43"), "prog_type:\t8\nprog_id:\t33\n").unwrap();
    let progs = dir.join("progs");
    fs::write(
        &progs,
        "12: lsm  name task_kill  tag 0123456789abcdef  gpl\n\
         \tpids northnarrow-age(1234)\n\
         21: lsm  name restrict_filesystems  tag e8932b6bae2b9745  gpl\n\
         30: cgroup_skb  name sd_fw_egress  tag 6deef7357e7b4530  gpl\n\
         31: lsm  name other_edr  tag 1111111111111111  gpl\n\
         \tloaded_at 2026-11-20T20:41:00+0000  uid 0\n",
    )
    .unwrap();
    write_exec(
        &stub.join("bpftool"),
        &format!(
            "[ -e {d}/no-bpftool ] && exit 255; [ \"$1 $2\" = \"prog show\" ] && cat {p}; exit 0",
            d = dir.display(),
            p = progs.display()
        ),
    );
    write_exec(&stub.join("sleep"), "exit 0");
    let wait = section(
        "deploy/install.sh",
        "wait_own_programs_unloaded() {",
        "\n}\n",
    );
    let run = |call: &str| {
        let out = Command::new("bash")
            .arg("-c")
            .arg(format!(
                "set -euo pipefail\nPROC_ROOT={proc}\nLSM_DRAIN_TIMEOUT=1\n\
                 OWN_IDS_FILE={d}/none\nBPFFS_ROOT={d}/pins\n{a}\n{wait}\n}}\n{call}",
                proc = dir.join("proc").display(),
                d = dir.display()
            ))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    stub.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    let (rc, out, err) = run("lsm_progs_left");
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        out,
        "12: lsm  name task_kill  tag 0123456789abcdef  gpl\n\
         31: lsm  name other_edr  tag 1111111111111111  gpl\n"
    );
    let (rc, out, _) = run("pid1_prog_ids");
    assert_eq!((rc, out.as_str()), (0, "21 33 120 "));
    // install.sh's wait: two programs left, then only PID 1's
    let (rc, _, err) = run("wait_own_programs_unloaded ''");
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("2 LSM program(s) still loaded") && err.contains("31: lsm"),
        "{err}"
    );
    fs::write(
        &progs,
        "21: lsm  name restrict_filesystems  tag e8932b6bae2b9745  gpl\n",
    )
    .unwrap();
    let (rc, out, err) = run("wait_own_programs_unloaded ''");
    assert_eq!(rc, 0, "{out}{err}");
    assert!(out.contains("but those PID 1 holds"), "{out}");
    // no answer from bpftool, no PID 1 descriptors: nothing listed, no error
    fs::write(dir.join("no-bpftool"), "").unwrap();
    fs::remove_dir_all(&fdinfo).unwrap();
    let (rc, out, err) = run("lsm_progs_left; pid1_prog_ids");
    assert_eq!((rc, out.as_str()), (0, ""), "{err}");
}

/// Lot 377 (the mini-hunt of the half-install's uninstall): a unit restart
/// between the stop and the removal of the unit files (the watchdog's
/// `Restart=always` after a refused start; `systemctl kill` does not cancel
/// a pending restart, `RefuseManualStop=` refuses the stop) makes the pin
/// root again through the agent unit's pin-lock step. After the units'
/// removal and the reload, a pin root with no unit process is removed; one
/// a unit process may still hold stays; none, nothing is done.
#[test]
fn uninstall_removes_a_pin_root_made_again_after_the_units_are_gone() {
    let text = read("deploy/uninstall.sh");
    let call = text
        .rfind("\nlate_pin_sweep\n")
        .expect("late_pin_sweep is run");
    let units_removed = text
        .find("rm -f \"$UNIT_DIR/$u.service\"")
        .expect("the unit files are removed");
    let reload = text[..call].rfind("\nsystemctl daemon-reload\n").unwrap();
    assert!(units_removed < reload && reload < call);
    let sweep = block("deploy/uninstall.sh", "late_pin_sweep");
    for (case, procs, removed) in [
        ("sweep-none", "", true),
        ("sweep-agent-proc", "northnarrow-agent", false),
        ("sweep-watchdog-proc", "northnarrow-watchdog", false),
    ] {
        let dir = case_dir(&format!("late-pin-{case}"));
        fs::create_dir_all(dir.join("pins")).unwrap();
        let out = Command::new("bash")
            .arg("-c")
            .arg(format!(
                "set -euo pipefail\nT={d}\nBPFFS_ROOT=$T/pins\n\
                 log() {{ echo \"LOG $*\"; }}\npins_present() {{ [[ -d $BPFFS_ROOT ]]; }}\n\
                 remove_pins() {{ rm -rf \"$BPFFS_ROOT\"; }}\n\
                 nn_unit_has_procs() {{ [[ \"$1\" == '{procs}' ]]; }}\n{sweep}\nlate_pin_sweep\n\
                 late_pin_sweep\necho done",
                d = dir.display()
            ))
            .output()
            .unwrap();
        let so = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && so.ends_with("done\n"),
            "{case}: {out:?}"
        );
        assert_eq!(!dir.join("pins").exists(), removed, "{case}: {so}");
        assert_eq!(
            so.matches("removing it").count(),
            usize::from(removed),
            "{case}: {so}"
        );
    }
}

// ── Lot 2.4a: the scripts move to the window per process tree ───────────
//
// One test per call site of #654's table: the verb each one uses, the
// host-wide fallback an older installed nn-admin gets, the skip inside
// `window-run`, the clean re-run of a root login shell, the leases before
// `systemctl disable`, the package hooks.

const TREE_KEY_ARGS: &str = "--window-secs 600";

/// The same `tree_window` block in both scripts.
#[test]
fn both_scripts_share_the_tree_window_block() {
    let a = block("deploy/install.sh", "tree_window");
    assert_eq!(a, block("deploy/uninstall.sh", "tree_window"));
    for f in [
        "open_trusted_installer_window() {",
        "stop_nn_units() {",
        "disable_nn_unit() {",
        "clean_env_before_grant() {",
    ] {
        assert!(a.contains(f), "{f}");
    }
}

/// The shell's list of the variables the window's exec rule judges
/// dangerous is the kernel's (`common/src/window_tree.rs`, DANGEROUS_ENV):
/// the prefixes (no `=`) and the exact names.
#[test]
fn the_scripts_dangerous_variables_are_the_kernel_s() {
    let rust = read("common/src/window_tree.rs");
    let at = rust.find("pub const DANGEROUS_ENV:").unwrap();
    let at = at + rust[at..].find("= [").unwrap();
    let list = &rust[at..at + rust[at..].find("];").unwrap()];
    let (mut prefixes, mut names) = (Vec::new(), Vec::new());
    for e in list.split("b\"").skip(1) {
        let e = &e[..e.find('"').unwrap()];
        match e.strip_suffix('=') {
            Some(n) => names.push(n.to_string()),
            None => prefixes.push(e.to_string()),
        }
    }
    let blk = block("deploy/install.sh", "tree_window");
    let shell = |var: &str| -> Vec<String> {
        let at = blk.find(&format!("{var}=\"")).unwrap() + var.len() + 2;
        blk[at..at + blk[at..].find('"').unwrap()]
            .split_whitespace()
            .map(str::to_string)
            .collect()
    };
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    assert_eq!(sorted(shell("NN_DANGEROUS_ENV_PREFIXES")), sorted(prefixes));
    assert_eq!(sorted(shell("NN_DANGEROUS_ENV_NAMES")), sorted(names));
}

/// A run again (clean, or under window-run) keeps every setting a script
/// reads from its environment (`NAME=${NAME:-…}`), named in NN_SCRIPT_ENV.
#[test]
fn a_run_again_keeps_every_setting_of_the_script() {
    for script in ["deploy/install.sh", "deploy/uninstall.sh"] {
        let text = read(script);
        let at = text.find("NN_SCRIPT_ENV=(").unwrap() + "NN_SCRIPT_ENV=(".len();
        let kept: Vec<&str> = text[at..at + text[at..].find(')').unwrap()]
            .split_whitespace()
            .collect();
        // (a name the script assigns itself first is no setting: GRANT_KEY)
        let mut read_from_env = Vec::new();
        let mut own = Vec::new();
        for l in text.lines() {
            let l = l.trim_start();
            let Some((name, rest)) = l.split_once('=') else {
                continue;
            };
            if !name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') || name.is_empty() {
                continue;
            }
            match rest.strip_prefix("${").and_then(|r| r.split_once(":-")) {
                Some((var, _)) if !own.contains(&var.to_string()) => {
                    read_from_env.push(var.to_string())
                }
                Some(_) => {}
                None => own.push(name.to_string()),
            }
        }
        assert!(read_from_env.len() > 10, "{script}");
        for v in &read_from_env {
            assert!(
                kept.contains(&v.as_str()),
                "{script}: {v} is not kept by a run again"
            );
        }
    }
}

/// `dangerous_env_var` of the block, with exactly `vars` (and PATH).
fn dangerous(vars: &[(&str, String)]) -> String {
    let script = format!(
        "{}\ndangerous_env_var || echo NONE\n",
        block("deploy/install.sh", "tree_window")
    );
    let mut cmd = Command::new("bash");
    cmd.arg("-c")
        .arg(script)
        .env_clear()
        .env("PATH", "/usr/bin:/bin");
    for (k, v) in vars {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Named (row 4): what the window's exec rule judges dangerous is found in
/// the environment a script's children get — an exported function (bash's
/// own import of `BASH_FUNC_which%%` re-exported), a prefix family, an
/// exact name, the kernel's bounds — and a clean one passes.
#[test]
fn the_dangerous_variables_are_found_in_the_children_s_environment() {
    let s = |v: &str| v.to_string();
    assert_eq!(dangerous(&[("HOME", s("/root"))]), "NONE");
    assert_eq!(
        dangerous(&[("BASH_FUNC_which%%", s("() {  echo which\n}"))]),
        "BASH_FUNC_which%%"
    );
    assert_eq!(dangerous(&[("LD_PRELOAD", s("/x.so"))]), "LD_PRELOAD");
    assert_eq!(dangerous(&[("LUA_PATH_5_4", s("x"))]), "LUA_PATH_5_4");
    assert_eq!(dangerous(&[("GIT_SSH_COMMAND", s("x"))]), "GIT_SSH_COMMAND");
    assert_eq!(dangerous(&[("ENV", s("/x"))]), "ENV");
    assert_eq!(
        dangerous(&[("ENVIRONMENT", s("prod"))]),
        "NONE",
        "exact names"
    );
    assert_eq!(
        dangerous(&[("GIT_DIR", s("/x"))]),
        "NONE",
        "only git's listed ones"
    );
    let many: Vec<(String, String)> = (0..130).map(|i| (format!("V{i}"), s("x"))).collect();
    let many: Vec<(&str, String)> = many.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    assert_eq!(dangerous(&many), "more than 128 variables");
    assert_eq!(
        dangerous(&[("BIG", "x".repeat(5000))]),
        "BIG (longer than 4096 bytes)"
    );
    let wide: Vec<(String, String)> = (0..10)
        .map(|i| (format!("W{i}"), "y".repeat(4000)))
        .collect();
    let wide: Vec<(&str, String)> = wide.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    assert_eq!(dangerous(&wide), "more than 32 KiB of variables");
}

/// Named (rows 1 and 2): `--package-stop` under our package's scriptlet (dpkg's
/// or rpm's variable naming it) asks `installer-window --for-package`, the
/// window's number exported to `window-stop`, which stands both roles down —
/// systemd's signals (refused in a window per tree) never sent, no host-wide
/// grant, the path recorded.
#[test]
fn a_package_stop_under_our_scriptlet_asks_the_package_manager_s_window() {
    for var in ["DPKG_MAINTSCRIPT_PACKAGE", "RPM_PACKAGE_NAME"] {
        let both = ["northnarrow-agent", "northnarrow-watchdog"];
        let host = Host::new(&format!("tree-for-package-{var}"), &both, true, true);
        host.tree_admin();
        host.set_env(var, "northnarrow");
        let r = host.install("stop", false, Some("key-role"));
        assert_eq!(r.status, 0, "{var}: {r:#?}");
        let t = host.dir.display();
        assert!(
            r.calls.iter().any(|c| c
                == &format!(
                    "nn-admin installer-window --key {t}/key-role {TREE_KEY_ARGS} --for-package"
                )),
            "{var}: {r:#?}"
        );
        assert_eq!(host.file("stop-gen"), "5\n", "{var}");
        assert!(
            !r.calls.iter().any(|c| c.starts_with("systemctl kill")),
            "{r:#?}"
        );
        assert!(
            !r.calls
                .iter()
                .any(|c| c.contains("trusted-installer-grant")),
            "{r:#?}"
        );
        assert!(!host.pins_left(), "{var}");
        assert!(
            host.file("logged").contains(
                "trusted-installer window: tree (installer-window --for-package, window 5)"
            ),
            "{}",
            host.file("logged")
        );
        assert!(
            r.stdout
                .contains("RESULT restart=[northnarrow-watchdog northnarrow-agent]"),
            "{r:#?}"
        );
        // another package's scriptlet is not ours
        let host = Host::new(&format!("tree-other-package-{var}"), &both, true, true);
        host.tree_admin();
        host.set_env(var, "othername");
        let r = host.install("stop", false, Some("key-role"));
        assert!(
            !r.calls.iter().any(|c| c.contains("--for-package")),
            "{r:#?}"
        );
    }
}

/// Named test (the re-check of #694, N1): a rollback's gate a package's
/// pre-unpack step finds beside the running agent (one a failed unpack
/// left) is stale, as for install.sh, and goes before the stop — left, the
/// units it stops would not start again (no NorthNarrow until the reboot).
/// With no agent running it stays; one that cannot be removed stops the
/// step before anything is stopped.
#[test]
fn a_package_s_pre_unpack_step_lifts_a_gate_left_beside_the_running_agent() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    for (case, running) in [
        ("running", &both[..]),
        ("none", &both[..]),
        ("filled", &both[..]),
        ("down", &[][..]),
    ] {
        let host = Host::new(
            &format!("pkg-stop-stale-gate-{case}"),
            running,
            case != "down",
            true,
        );
        host.tree_admin();
        host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
        let gate = host.dir.join("run/upgrade-rollback.lock");
        if case != "none" {
            fs::create_dir_all(gate.join(if case == "filled" { "x" } else { "" })).unwrap();
        }
        let r = host.install("stop", false, Some("key-role"));
        assert_eq!(r.status, i32::from(case == "filled"), "{case}: {r:#?}");
        assert_eq!(
            gate.exists(),
            case == "down" || case == "filled",
            "{case}: {r:#?}"
        );
        assert_eq!(
            r.stderr
                .contains("WARNING: an earlier rollback's gate on our units"),
            case == "running",
            "{case}: {r:#?}"
        );
        if case == "filled" {
            assert!(r.stderr.contains("could not be removed"), "{r:#?}");
            assert!(!r.calls.iter().any(|c| c.contains("window-stop")), "{r:#?}");
        }
    }
}

/// Named (row 1): the package's own copy of the script (dpkg or rpm owns it)
/// asks a window rooted at itself, `--script <its path>`; a copy no package
/// owns is not one.
#[test]
fn the_package_s_own_copy_asks_a_window_rooted_at_itself() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    for (case, dpkg, rpm, packaged) in [
        ("dpkg", "echo \"northnarrow: $3\"", "exit 1", true),
        ("rpm", "exit 1", "echo northnarrow", true),
        ("other", "echo \"other: $3\"", "exit 1", false),
        ("outside", "echo \"northnarrow: $3\"", "exit 1", false),
    ] {
        let host = Host::new(&format!("tree-script-{case}"), &both, true, true);
        host.tree_admin();
        write_exec(&host.dir.join("stub/dpkg-query"), dpkg);
        write_exec(&host.dir.join("stub/rpm"), rpm);
        let r = host.install_with(
            "stop",
            false,
            Some("key-role"),
            "$T/bin/northnarrow-agent",
            if case == "outside" {
                "NN_SCRIPT_PATH=/opt/northnarrow/deploy/install.sh"
            } else {
                "NN_SCRIPT_PATH=/usr/share/northnarrow/deploy/install.sh"
            },
        );
        let asked = r
            .calls
            .iter()
            .any(|c| c.contains("--window-secs 600 --script "));
        assert_eq!(asked, packaged, "{case}: {r:#?}");
        if packaged {
            assert_eq!(r.status, 0, "{case}: {r:#?}");
            assert_eq!(host.file("stop-gen"), "5\n");
        } else {
            // no package vouches for it: window-run's window instead
            assert!(host.dir.join("window-run.args").exists(), "{case}: {r:#?}");
        }
    }
}

/// Named (row 1): a copy no package vouches for (a release tarball, a source
/// tree) runs again under `nn-admin window-run`, before anything is stopped:
/// its settings, the agent started for the window and its arguments handed
/// on, uninstall.sh's confirmed (`--yes`).
#[test]
fn a_copy_no_package_vouches_for_runs_again_under_window_run() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("tree-window-run-install", &both, true, true);
    host.tree_admin();
    let r = host.install_with(
        "full",
        true,
        Some("key-role"),
        "$T/bin/northnarrow-agent",
        "NN_ARGS=(--upgrade --grant-key k)",
    );
    let t = host.dir.display().to_string();
    let args: Vec<String> = host
        .file("window-run.args")
        .lines()
        .map(str::to_string)
        .collect();
    let head: Vec<&str> = args.iter().take(7).map(String::as_str).collect();
    assert_eq!(
        head,
        [
            "window-run",
            "--key",
            &format!("{t}/key-role"),
            "--window-secs",
            "600",
            "--",
            "/usr/bin/env"
        ],
        "{r:#?}"
    );
    assert_eq!(args[7], "NN_WINDOW_RUN_AGAIN=1", "{args:?}");
    for kept in [
        format!("BIN_DIR={t}/bin"),
        format!("BPFFS_ROOT={t}/pins"),
        format!("STAGE_ROOT={t}"),
        "NN_STARTED_FOR_WINDOW=0".to_string(),
    ] {
        assert!(args.contains(&kept), "{kept}: {args:?}");
    }
    let bash = args.iter().position(|a| a == "/bin/bash").expect("bash");
    assert_eq!(
        &args[bash + 1..],
        [
            // lot 2.8i (the review of #689, F1): bash in privileged mode
            "-p".to_string(),
            format!("{t}/install-self.sh"),
            "--upgrade".into(),
            "--grant-key".into(),
            "k".into()
        ]
    );
    assert!(
        !r.calls.iter().any(|c| c.contains("installer-window")),
        "{r:#?}"
    );
    assert_eq!(
        fs::read_to_string(host.dir.join("state.northnarrow-agent")).unwrap(),
        "active\n"
    );
    let host = Host::new("tree-window-run-uninstall", &both, true, true);
    host.tree_admin();
    let r = host.uninstall(false, Some("key-role"));
    let args: Vec<String> = host
        .file("window-run.args")
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        args.iter().rev().take(2).collect::<Vec<_>>(),
        [
            &"--yes".to_string(),
            &format!("{t2}/uninstall-self.sh", t2 = host.dir.display())
        ],
        "{r:#?}"
    );
    assert!(
        !r.calls.iter().any(|c| c.starts_with("systemctl disable")),
        "{r:#?}"
    );
}

/// Named (row 1, the fallback): an installed nn-admin older than the window
/// per process tree (v0.1.1-alpha's) gets its host-wide grant, said on one
/// line and recorded, by both scripts.
#[test]
fn an_older_nn_admin_gets_the_deprecated_host_wide_window_said_once() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("tree-legacy-install", &both, true, true);
    let r = host.install("full", true, Some("key-role"));
    assert_eq!(r.status, 0, "{r:#?}");
    let line = "predates the window per process tree: using its deprecated host-wide window";
    assert_eq!(r.stdout.matches(line).count(), 1, "{r:#?}");
    assert_eq!(r.called(GRANT), 1, "{r:#?}");
    assert!(
        host.file("logged")
            .contains("trusted-installer window: host-wide")
    );
    let host = Host::new("tree-legacy-uninstall", &both, true, true);
    let r = host.uninstall(false, Some("key-role"));
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(r.stdout.matches(line).count(), 1, "{r:#?}");
    assert_eq!(r.called(GRANT), 1, "{r:#?}");
}

/// Named (row 5): inside `nn-admin window-run` (NN_WINDOW_GENERATION set when
/// the script started) the script asks no window of its own — a second grant
/// is refused while one is open — and stops the units with that window's
/// number; a package stop without a key does too.
#[test]
fn inside_window_run_the_script_asks_no_window_of_its_own() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    for (case, mode, key) in [
        ("upgrade", "full", Some("key-role")),
        ("stop-nokey", "stop", None),
    ] {
        let host = Host::new(&format!("tree-inherited-{case}"), &both, true, false);
        host.tree_admin();
        fs::write(host.dir.join("tree-window"), "").unwrap();
        host.set_env("NN_WINDOW_GENERATION", "12");
        let r = host.install(mode, mode == "full", key);
        assert_eq!(r.status, 0, "{case}: {r:#?}");
        assert!(
            !r.calls.iter().any(|c| c.contains("installer-window")
                || c.contains("window-run")
                || c.contains("trusted-installer-grant")),
            "{case}: {r:#?}"
        );
        assert_eq!(host.file("stop-gen"), "12\n", "{case}");
        assert!(
            r.stdout.contains("inside the trusted-installer window 12"),
            "{r:#?}"
        );
        assert!(
            host.file("logged")
                .contains("trusted-installer window: inherited (window 12)")
        );
    }
}

/// Named (row 4): a root login shell's exported function (RHEL's
/// `BASH_FUNC_which%%`) never reaches the window: before its grant the
/// script runs again with `env -i`, the kept variables (window-run's, our
/// scriptlet's, its own settings) and the system PATH; still dirty after
/// that, it asks no window.
#[test]
fn a_root_login_shell_s_functions_never_reach_the_window() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("tree-login-shell", &both, true, true);
    host.tree_admin();
    host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
    host.set_env("BASH_FUNC_which%%", "() {  echo which; }");
    let t = host.dir.display().to_string();
    fs::write(
        host.dir.join("install-self.sh"),
        format!("env > {t}/reexec.env\nprintf '%s\\n' \"$@\" > {t}/reexec.args\n"),
    )
    .unwrap();
    let r = host.install_with(
        "stop",
        false,
        Some("key-role"),
        "$T/bin/northnarrow-agent",
        "NN_ARGS=(--package-stop)",
    );
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(r.stdout.contains("carries BASH_FUNC_which%%"), "{r:#?}");
    assert!(
        !r.calls.iter().any(|c| c.contains("installer-window")),
        "no grant before: {r:#?}"
    );
    let env = host.file("reexec.env");
    assert!(!env.contains("BASH_FUNC"), "{env}");
    for want in [
        "NN_CLEAN_ENV=1".to_string(),
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        format!("BIN_DIR={t}/bin"),
        "DPKG_MAINTSCRIPT_PACKAGE=northnarrow".to_string(),
        format!("HOME={t}"),
    ] {
        assert!(env.lines().any(|l| l == want), "{want}: {env}");
    }
    assert_eq!(host.file("reexec.args"), "--package-stop\n");
    // its clean run still dirty: no window
    let host = Host::new("tree-login-shell-again", &both, true, true);
    host.tree_admin();
    host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
    host.set_env("BASH_FUNC_which%%", "() {  echo which; }");
    host.set_env("NN_CLEAN_ENV", "1");
    let r = host.install("stop", false, Some("key-role"));
    assert_ne!(r.status, 0, "{r:#?}");
    assert!(
        r.stderr.contains("after its clean re-run: no window"),
        "{r:#?}"
    );
    assert!(
        !r.calls.iter().any(|c| c.contains("installer-window")),
        "{r:#?}"
    );
}

/// Named (row 3): in a window per tree uninstall.sh leases each enablement
/// link (armed by the running agent) just before its `systemctl disable`,
/// then the agent's controlled stop stands both roles down.
#[test]
fn uninstall_leases_each_link_before_its_disable_then_stops_the_units() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("tree-uninstall-leases", &both, true, true);
    host.tree_admin();
    host.links();
    write_exec(
        &host.dir.join("stub/dpkg-query"),
        "echo \"northnarrow: $3\"",
    );
    let r = host.uninstall_with(
        false,
        Some("key-role"),
        "NN_SCRIPT_PATH=/usr/share/northnarrow/deploy/uninstall.sh",
    );
    assert_eq!(r.status, 0, "{r:#?}");
    let t = host.dir.display();
    let stop = r
        .index("nn-admin window-stop")
        .expect("the controlled stop");
    for u in ["northnarrow-watchdog", "northnarrow-agent"] {
        let lease = r
            .index(&format!(
                "nn-admin window-lease --link {t}/links/multi-user.target.wants/{u}.service"
            ))
            .unwrap_or_else(|| panic!("{u}: {r:#?}"));
        let disable = r.index(&format!("systemctl disable {u}.service")).unwrap();
        assert!(lease < disable && disable < stop, "{u}: {r:#?}");
        assert_eq!(host.file(&format!("enabled.{u}")), "disabled\n", "{u}");
    }
    assert!(
        !r.calls.iter().any(|c| c.starts_with("systemctl kill")),
        "{r:#?}"
    );
}

/// Named (row 3): a controlled stop the agent refuses after the disable
/// enables the units again (an enable is never refused) and removes nothing.
#[test]
fn a_refused_controlled_stop_enables_the_units_again() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("tree-uninstall-stop-refused", &both, true, true);
    host.tree_admin();
    host.links();
    write_exec(
        &host.dir.join("stub/dpkg-query"),
        "echo \"northnarrow: $3\"",
    );
    fs::write(host.dir.join("stop-refused"), "").unwrap();
    let r = host.uninstall_with(
        false,
        Some("key-role"),
        "NN_SCRIPT_PATH=/usr/share/northnarrow/deploy/uninstall.sh",
    );
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        r.calls.iter().any(|c| c
            == "systemctl enable northnarrow-watchdog.service northnarrow-agent.service"),
        "{r:#?}"
    );
    assert!(
        r.stderr.contains("nothing was disabled or removed"),
        "{r:#?}"
    );
    assert!(host.pins_left());
}

/// Named (row 3): `disable_nn_unit` (the uninstall's disables and
/// `finish_at_boot`'s) leases each link in a window per tree and never
/// outside one; no plain `systemctl disable` of our units is left in
/// uninstall.sh.
#[test]
fn every_disable_of_our_units_goes_through_its_leases() {
    let text = read("deploy/uninstall.sh");
    let fab = block("deploy/uninstall.sh", "finish_at_boot");
    // (the fix round of #658: its own check below reports a disable that
    // did not take, so the failure is not fatal there)
    assert!(
        fab.contains("        disable_nn_unit \"$u\" || true\n"),
        "{fab}"
    );
    for l in text.lines() {
        let l = l.trim_start();
        if l.starts_with('#') || l.starts_with("echo ") || l.contains("FINISH_UNIT") {
            continue;
        }
        assert!(
            !l.starts_with("systemctl disable \"$u.service\"")
                || l.ends_with("2>/dev/null || true"),
            "{l}"
        );
    }
    let blk = block("deploy/uninstall.sh", "tree_window");
    assert_eq!(
        text.matches("systemctl disable \"$u.service\"").count(),
        blk.matches("systemctl disable \"$u.service\"").count(),
        "only disable_nn_unit disables our units"
    );
    for (path, leased) in [("tree", true), ("", false)] {
        let host = Host::new(
            &format!("tree-disable-{leased}"),
            &["northnarrow-agent"],
            true,
            false,
        );
        host.tree_admin();
        host.links();
        fs::write(host.dir.join("tree-window"), "").unwrap();
        let r = host.run(
            &format!("BIN_DIR=$T/bin; ENABLE_LINK_ROOT=$T/links; NN_SELF=uninstall.sh\n{blk}\nWINDOW_PATH={path}"),
            "disable_nn_unit northnarrow-agent || echo \"RESULT rc=$?\"",
        );
        // the fix round of #658 (item 6): outside a window per tree the
        // disable PID 1 is refused no longer passes in silence — said, 1
        assert_eq!(r.status, 0, "{r:#?}");
        assert_eq!(r.stdout.contains("RESULT rc=1"), !leased, "{r:#?}");
        assert_eq!(
            r.stderr.contains("still enabled after its disable"),
            !leased,
            "{r:#?}"
        );
        assert_eq!(
            r.calls.iter().any(|c| c.contains("window-lease")),
            leased,
            "{r:#?}"
        );
        assert_eq!(
            host.file("enabled.northnarrow-agent") == "disabled\n",
            leased,
            "{path}: {r:#?}"
        );
    }
}

/// Named (row 6): the pre-unpack hook names `window-run` (where the
/// installed nn-admin knows it), never the host-wide grant; the pre-removal
/// hook disables the units only once their pins are gone.
#[test]
fn the_package_hooks_name_window_run_and_disable_after_the_pins() {
    let preinst = read("deploy/release/pkg/preinst.sh");
    assert!(!preinst.contains("trusted-installer-grant"), "{preinst}");
    assert!(
        preinst.contains("$bindir/nn-admin window-run --key <admin.key> -- <package command>"),
        "{preinst}"
    );
    let dir = case_dir("tree-prerm");
    let stub = dir.join("stub");
    fs::create_dir_all(&stub).unwrap();
    write_exec(
        &stub.join("systemctl"),
        r#"echo "systemctl $*" >> "$NN_TEST_DIR/calls""#,
    );
    write_exec(&dir.join("install.sh"), "exit 0");
    let prerm = read("deploy/release/pkg/prerm.sh")
        .replace(
            "/usr/share/northnarrow/deploy/install.sh",
            &dir.join("install.sh").display().to_string(),
        )
        .replace("rm -f /run/northnarrow-pkg-restart", ":");
    for pins in [true, false] {
        let _ = fs::remove_file(dir.join("calls"));
        let root = dir.join("pins");
        if pins {
            fs::create_dir_all(&root).unwrap();
        } else {
            let _ = fs::remove_dir_all(&root);
        }
        let out = Command::new("sh")
            .arg("-c")
            .arg(&prerm)
            .arg("prerm")
            .arg("remove")
            .env("PATH", format!("{}:/usr/bin:/bin", stub.display()))
            .env("NN_TEST_DIR", &dir)
            .env("BPFFS_ROOT", &root)
            .output()
            .unwrap();
        let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
        assert_eq!(out.status.success(), !pins, "{out:?}");
        assert_eq!(calls.contains("systemctl disable"), !pins, "{calls}");
    }
}

/// Lot 2.4a, the lab round on AlmaLinux 9 (rpm 4.16.1, dnf 4.14): rpm gives
/// its scriptlets no RPM_* variable, and the agent admits `installer-window
/// --for-package` only with our package's scriptlet on the window's line —
/// every upgrade by rpm or dnf was refused. The rpm hooks (a numeric
/// argument) name their package to the install.sh they run, whatever the
/// environment held; the deb hooks leave it to dpkg
/// (DPKG_MAINTSCRIPT_PACKAGE).
#[test]
fn the_rpm_hooks_name_their_package_to_install_sh() {
    let dir = case_dir("rpm-hook-name");
    let (stub, bin) = (dir.join("stub"), dir.join("bin"));
    fs::create_dir_all(&stub).unwrap();
    fs::create_dir_all(&bin).unwrap();
    write_exec(&stub.join("systemctl"), "exit 0");
    write_exec(&bin.join("nn-admin"), "exit 0");
    let probe = r#"echo "${RPM_PACKAGE_NAME:-unset}" >> "$NN_TEST_DIR/names"; exit 0"#;
    write_exec(&dir.join("install.sh"), probe);
    let prerm = read("deploy/release/pkg/prerm.sh")
        .replace(
            "/usr/share/northnarrow/deploy/install.sh",
            &dir.join("install.sh").display().to_string(),
        )
        .replace("rm -f /run/northnarrow-pkg-restart", ":");
    let preinst = read("deploy/release/pkg/preinst.sh")
        .replace(
            "[ -x /usr/bin/nn-admin ]; then bindir=/usr/bin",
            &format!("[ -x {b}/nn-admin ]; then bindir={b}", b = bin.display()),
        )
        .replace(
            "/run/nn-pkg-install.",
            &format!("{}/nn-pkg-install.", dir.display()),
        )
        .replace("@INSTALL_SH@", probe);
    assert!(!preinst.contains("/usr/bin/nn-admin ]"), "{preinst}");
    for (name, hook, arg, inherited, want) in [
        ("preinst", &preinst, "2", None, "northnarrow"),
        ("preinst", &preinst, "1", Some("other"), "northnarrow"),
        ("preinst", &preinst, "upgrade", None, "unset"),
        ("prerm", &prerm, "0", None, "northnarrow"),
        ("prerm", &prerm, "0", Some("other"), "northnarrow"),
        ("prerm", &prerm, "remove", None, "unset"),
    ] {
        let _ = fs::remove_file(dir.join("names"));
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(hook)
            .arg(name)
            .arg(arg)
            .env("PATH", format!("{}:/usr/bin:/bin", stub.display()))
            .env("NN_TEST_DIR", &dir)
            .env("BPFFS_ROOT", dir.join("no-pins"))
            .env_remove("RPM_PACKAGE_NAME")
            .env_remove("DPKG_MAINTSCRIPT_PACKAGE");
        if let Some(v) = inherited {
            cmd.env("RPM_PACKAGE_NAME", v);
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{name} {arg}: {out:?}");
        assert_eq!(
            fs::read_to_string(dir.join("names")).unwrap_or_default(),
            format!("{want}\n"),
            "{name} {arg}: the package install.sh is told"
        );
    }
}

/// Lot 2.4c, lab r8 on AlmaLinux 9: power lost during the rpm transaction
/// (after the new package's files, before the old one's erase) leaves both
/// versions recorded, and the operator's reinstall with the key then gives
/// the hooks 3 (rpm counts the instances recorded once the step is done).
/// The hooks took 3 for none of their cases: the pre-unpack hook ran
/// nothing, and the running agent's protection refused the unpack
/// ("cpio: rename failed"). Any count of 2 or more is an upgrade.
#[test]
fn an_rpm_reinstall_after_a_power_loss_still_runs_our_hooks() {
    let dir = case_dir("rpm-hook-count");
    let (stub, bin) = (dir.join("stub"), dir.join("bin"));
    fs::create_dir_all(&stub).unwrap();
    fs::create_dir_all(&bin).unwrap();
    write_exec(&stub.join("systemctl"), "exit 0");
    write_exec(&bin.join("nn-admin"), "exit 0");
    let probe = r#"echo "${RPM_PACKAGE_NAME:-unset} $*" >> "$NN_TEST_DIR/steps"; exit 0"#;
    write_exec(&dir.join("install.sh"), probe);
    let b = bin.display().to_string();
    let preinst = read("deploy/release/pkg/preinst.sh")
        .replace(
            "[ -x /usr/bin/nn-admin ]; then bindir=/usr/bin",
            &format!("[ -x {b}/nn-admin ]; then bindir={b}"),
        )
        .replace(
            "[ \"$bindir\" = /usr/bin ]",
            &format!("[ \"$bindir\" = {b} ]"),
        )
        .replace(
            "/run/nn-pkg-install.",
            &format!("{}/nn-pkg-install.", dir.display()),
        )
        .replace("@INSTALL_SH@", probe);
    assert!(!preinst.contains("= /usr/bin ]"), "{preinst}");
    let postinst = read("deploy/release/pkg/postinst.sh").replace(
        "/usr/share/northnarrow/deploy/install.sh",
        &dir.join("install.sh").display().to_string(),
    );
    // the removal hook reads the count the other way (the instances left):
    // with both versions recorded, the older one's erase leaves 1 — not a
    // removal — and only the last one's (0) stops the agent
    let prerm = read("deploy/release/pkg/prerm.sh")
        .replace(
            "/usr/share/northnarrow/deploy/install.sh",
            &dir.join("install.sh").display().to_string(),
        )
        .replace("rm -f /run/northnarrow-pkg-restart", ":");
    for (name, hook, arg, want) in [
        ("preinst", &preinst, "1", Some("--package-stop")),
        ("preinst", &preinst, "2", Some("--package-prepare")),
        ("preinst", &preinst, "3", Some("--package-prepare")),
        ("preinst", &preinst, "12", Some("--package-prepare")),
        ("preinst", &preinst, "0", None),
        (
            "postinst",
            &postinst,
            "1",
            Some("--package-configure --defer-health-check"),
        ),
        (
            "postinst",
            &postinst,
            "2",
            Some("--package-configure --defer-health-check"),
        ),
        (
            "postinst",
            &postinst,
            "3",
            Some("--package-configure --defer-health-check"),
        ),
        ("postinst", &postinst, "0", None),
        ("prerm", &prerm, "0", Some("--package-stop")),
        ("prerm", &prerm, "1", None),
        ("prerm", &prerm, "2", None),
    ] {
        let _ = fs::remove_file(dir.join("steps"));
        let out = Command::new("sh")
            .arg("-c")
            .arg(hook)
            .arg(name)
            .arg(arg)
            .env("PATH", format!("{}:/usr/bin:/bin", stub.display()))
            .env("NN_TEST_DIR", &dir)
            .env("BPFFS_ROOT", dir.join("no-pins"))
            .env_remove("RPM_PACKAGE_NAME")
            .env_remove("DPKG_MAINTSCRIPT_PACKAGE")
            .output()
            .unwrap();
        assert!(out.status.success(), "{name} {arg}: {out:?}");
        assert_eq!(
            fs::read_to_string(dir.join("steps")).unwrap_or_default(),
            want.map(|w| format!("northnarrow {w}\n"))
                .unwrap_or_default(),
            "{name} {arg}: the step install.sh is asked"
        );
    }
}

/// Row 9: the host-wide grant is asked only by the old-agent fallback
/// (`legacy_trusted_installer_grant`, called where the installed nn-admin
/// knows no `installer-window`) in the scripts and the package hooks.
#[test]
fn only_the_old_agent_fallback_asks_the_host_wide_window() {
    for script in [
        "deploy/install.sh",
        "deploy/uninstall.sh",
        "deploy/release/pkg/preinst.sh",
        "deploy/release/pkg/prerm.sh",
        "deploy/release/pkg/postinst.sh",
        "deploy/release/pkg/postrm.sh",
    ] {
        let text = read(script);
        let legacy = text.find("legacy_trusted_installer_grant() {");
        let legacy_end = legacy.map(|a| a + text[a..].find("\n}\n").unwrap());
        // the fix round of #658: nn_admin_help reads the verb in the help
        // (a pattern, never a call)
        let help = text.find("nn_admin_help() {");
        let help_end = help.map(|a| a + text[a..].find("\n}\n").unwrap());
        let mut at = 0;
        for l in text.lines() {
            let here = at;
            at += l.len() + 1;
            let t = l.trim_start();
            if t.starts_with('#') || !t.contains("trusted-installer-grant") {
                continue;
            }
            if help.is_some_and(|a| (a..help_end.unwrap()).contains(&here))
                && t.contains("[[ $help != *")
            {
                continue;
            }
            assert!(
                legacy.is_some_and(|a| (a..legacy_end.unwrap()).contains(&here)),
                "{script}: {l}"
            );
        }
        if legacy.is_some() {
            let blk = block(script, "tree_window");
            // the fix round of #658 (item 2): only the arm of a RUNNING
            // agent that provably has no window per process tree
            let fallback =
                "    agent_tree_window || at=$?\n    case $at in\n        0) ;;\n        1)\n";
            assert!(blk.contains(fallback), "{script}");
            assert_eq!(
                text.matches("legacy_trusted_installer_grant \"$key\"")
                    .count(),
                1
            );
            let call = blk.find("legacy_trusted_installer_grant \"$key\"").unwrap();
            let arm = blk.find(fallback).unwrap();
            let next = arm + blk[arm..].find("        *)\n").unwrap();
            assert!(arm < call && call < next, "{script}");
            // and the help is read (failing closed) before the decision
            assert!(blk.find("    nn_admin_help || return 1\n").unwrap() < arm);
        }
    }
}

/// Lot 2.4a: a lab whose two releases know the window per process tree
/// (`old_tree`: the installed one too; otherwise v0.1.1-alpha's kind).
fn tree_lab(case: &str, old_tree: bool, new: Build) -> Lab {
    let lab = Lab::new(case);
    lab.binaries(
        "old",
        Build {
            tree_window: old_tree,
            ..OLD
        },
    );
    lab.binaries(
        "new",
        Build {
            tree_window: true,
            ..new
        },
    );
    lab.install_old();
    lab
}

impl Lab {
    fn windows(&self) -> String {
        fs::read_to_string(self.root.join("windows")).unwrap_or_default()
    }
}

/// Named (rows 1, 2, 5 and 8, the whole run): an upgrade between two
/// releases that know the window per process tree, from a tree no package
/// vouches for, runs again under the installed `nn-admin window-run`, stops
/// both roles with `window-stop` inside that window, never asks the
/// host-wide one, runs the tree's agent from its root-owned staged copy
/// only (gone afterwards), and commits.
#[test]
fn an_upgrade_between_tree_window_releases_opens_no_host_wide_window() {
    let lab = tree_lab("tree-upgrade", true, NEW);
    let _ = fs::remove_file(lab.root.join("agent-runs"));
    let r = lab.upgrade();
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        r.stdout.contains("UPGRADE complete — health check passed"),
        "{r:#?}"
    );
    assert!(
        r.stdout.contains("running again under nn-admin window-run"),
        "{r:#?}"
    );
    let w = lab.windows();
    assert!(!w.contains("host-wide"), "{w}");
    assert!(w.contains("window-run 0.0.1 /usr/bin/env"), "{w}");
    assert!(w.contains("window-stop 0.0.1 7"), "{w}");
    assert_eq!(
        started(&r, "northnarrow-agent"),
        ["northnarrow-agent 0.0.2"]
    );
    assert!(
        !r.calls.iter().any(|c| c.starts_with("systemctl kill")),
        "{r:#?}"
    );
    assert!(lab.txn_entries().is_empty());
    let runs = fs::read_to_string(lab.root.join("agent-runs")).unwrap_or_default();
    let tree = lab.case.join("new").display().to_string();
    let stage = lab.case.join("tmp/nn-install-stage.").display().to_string();
    assert!(runs.lines().any(|l| l.starts_with(&stage)), "{runs}");
    assert!(!runs.lines().any(|l| l.starts_with(&tree)), "{runs}");
    let left: Vec<_> = fs::read_dir(lab.case.join("tmp"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("nn-install-stage.")
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// Named (the rollback's window): an upgrade whose new agent fails its
/// health check takes the new units down inside a window-run of the new
/// nn-admin (the first window was the replaced agent's), restores the
/// previous release and starts it — no host-wide window.
#[test]
fn a_rollback_takes_the_new_agent_down_inside_its_own_window_run() {
    let lab = tree_lab(
        "tree-rollback",
        true,
        Build {
            agent_fail: "health",
            ..NEW
        },
    );
    let r = lab.upgrade();
    assert_ne!(r.status, 0, "{r:#?}");
    assert!(r.stderr.contains("UPGRADE FAILED"), "{r:#?}");
    let w = lab.windows();
    assert!(!w.contains("host-wide"), "{w}");
    // lot 2.8i (the review of #689, F1): bash in privileged mode
    assert!(w.contains("window-run 0.0.2 /bin/bash -p -c"), "{w}");
    assert!(w.contains("window-stop 0.0.2 7"), "{w}");
    assert_eq!(lab.state("northnarrow-agent"), "active");
    assert_eq!(
        fs::read(lab.root.join("bin/northnarrow-agent")).unwrap(),
        fs::read(lab.case.join("old/target/release/northnarrow-agent")).unwrap()
    );
    assert!(lab.txn_entries().is_empty(), "{r:#?}");
}

/// The fourth re-check of #685 (NEW-A, b): the words of the agent's
/// refusal for its lost-mapping count (`common::window_tree::
/// MMAP_LOST_REFUSAL_MARK`), as the common crate spells them.
fn lost_count_mark() -> String {
    let src = read("common/src/window_tree.rs");
    let at = src
        .find("pub const MMAP_LOST_REFUSAL_MARK: &str = \"")
        .expect("the mark")
        + "pub const MMAP_LOST_REFUSAL_MARK: &str = \"".len();
    src[at..at + src[at..].find('"').unwrap()].to_string()
}

/// The fourth re-check of #685 (NEW-A, b): install.sh reads the agent's
/// own words — its constant is the common crate's.
#[test]
fn the_rollback_reads_the_agent_s_words_for_the_lost_mapping_count() {
    let mark = lost_count_mark();
    assert!(mark.ends_with(':') && !mark.contains('\''), "{mark}");
    let text = read("deploy/install.sh");
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("NN_LOST_COUNT_MARK="))
        .collect();
    assert_eq!(lines, [format!("NN_LOST_COUNT_MARK='{mark}'")]);
}

/// The fourth re-check of #685 (NEW-A, b): the rollback's window is asked
/// once more — on either path (window-run for a copy no package vouches
/// for, installer-window for the package's) — only after the agent's
/// refusal (exit 9) for its lost-mapping count, and only once: refused
/// twice, for another reason, or by another exit, it stops as before.
#[test]
fn the_rollback_s_window_is_asked_once_more_only_for_the_lost_mapping_count() {
    let mark = lost_count_mark();
    let fns = ["txn_lost_count_refusal", "txn_new_window"]
        .map(|f| shell_fn("deploy/install.sh", f))
        .join("\n");
    let mark_line = format!("NN_LOST_COUNT_MARK='{mark}'");
    let lost = format!("{mark} 1 shared writable mapping(s) of a file opened for writing");
    let other =
        "the census of the frozen code: a shared writable mapping of /usr/lib/x.so".to_string();
    for (path, refusals, why, code, asks, ok) in [
        ("window-run", 1, lost.clone(), 9, 2, true),
        ("window-run", 2, lost.clone(), 9, 2, false),
        ("window-run", 1, other.clone(), 9, 1, false),
        ("window-run", 1, lost.clone(), 3, 1, false),
        ("installer-window", 1, lost.clone(), 9, 2, true),
        ("installer-window", 2, lost.clone(), 9, 2, false),
        ("installer-window", 1, other.clone(), 9, 1, false),
        ("installer-window", 1, lost.clone(), 1, 1, false),
    ] {
        let case = format!("rollback-ask-{path}-{refusals}-{code}-{asks}");
        let dir = case_dir(&case);
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(dir.join("left"), refusals.to_string()).unwrap();
        fs::write(dir.join("why"), &why).unwrap();
        // the agent's refusal, `left` times, then the window
        let refuse = format!(
            "n=$(cat {d}/left); echo asked >> {d}/asked\n\
             if [ \"$n\" -gt 0 ]; then echo $((n - 1)) > {d}/left\n\
             echo \"$1: the agent refused the window (ActionFailed), nothing armed: $(cat {d}/why)\" >&2; exit {code}; fi",
            d = dir.display()
        );
        write_exec(
            &bin.join("nn-admin"),
            &format!("{refuse}\necho \"window-run ran\"; exit 0"),
        );
        let stubs = format!(
            "nn_admin_knows() {{ [[ $1 == window-run && {wr} == 1 ]]; }}\n\
             under_our_scriptlet() {{ return 1; }}\n\
             script_is_packaged() {{ return {packaged}; }}\n\
             txn_lock() {{ :; }}\n\
             nn_record_window() {{ echo \"recorded $*\"; }}\n\
             logger() {{ :; }}\n\
             open_trusted_installer_window() {{\n\
                 NN_WINDOW_REFUSAL=\"\"; NN_WINDOW_REFUSAL_RC=0\n\
                 local out rc=0\n\
                 out=$(\"$BIN_DIR/nn-admin\" installer-window 2>&1) || rc=$?\n\
                 if (( rc != 0 )); then NN_WINDOW_REFUSAL=$out; NN_WINDOW_REFUSAL_RC=$rc; printf '%s\\n' \"$out\" >&2; return 1; fi\n\
                 echo opened\n\
             }}",
            wr = u8::from(path == "window-run"),
            packaged = u8::from(path == "window-run"),
        );
        let out = Command::new("bash")
            .arg("-c")
            .arg(format!(
                "set -uo pipefail\nBIN_DIR={bin}\nGRANT_KEY={d}/key\nBPFFS_ROOT={d}/pins\n\
                 WINDOW_PATH=\"\"; NN_WINDOW_INHERITED=0\n{mark_line}\n{stubs}\n{fns}\n\
                 txn_new_window; echo \"rc=$?\"",
                bin = bin.display(),
                d = dir.display()
            ))
            .output()
            .expect("bash runs");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        let asked = fs::read_to_string(dir.join("asked")).unwrap_or_default();
        assert_eq!(asked.lines().count(), asks, "{case}: {stdout}{stderr}");
        assert_eq!(stdout.contains("rc=0"), ok, "{case}: {stdout}{stderr}");
        // said once, and only before the second ask (never a third)
        assert_eq!(
            stderr.matches("asking once more").count(),
            usize::from(asks == 2),
            "{case}: {stderr}"
        );
        // the refusal said, every time
        assert!(stderr.contains("nothing armed"), "{case}: {stderr}");
        if ok && path == "window-run" {
            assert!(stdout.contains("recorded window-run"), "{case}: {stdout}");
        }
        if ok && path == "installer-window" {
            assert!(stdout.contains("opened"), "{case}: {stdout}");
        }
    }
}

/// The fourth re-check of #685 (NEW-A, b): the shared tree_window block
/// keeps the agent's refusal (its words and its exit status) for its caller
/// — what the rollback reads to ask once more — and clears it on a grant.
#[test]
fn the_tree_window_block_keeps_the_agent_s_refusal_for_its_caller() {
    let mark = lost_count_mark();
    for script in ["deploy/install.sh", "deploy/uninstall.sh"] {
        let f = shell_fn(script, "open_trusted_installer_window");
        for (code, ok) in [(9, false), (0, true)] {
            let dir = case_dir(&format!(
                "tree-window-refusal-{}-{code}",
                script.replace('/', "-")
            ));
            let bin = dir.join("bin");
            fs::create_dir_all(&bin).unwrap();
            fs::write(dir.join("key"), "k").unwrap();
            write_exec(
                &bin.join("nn-admin"),
                &format!(
                    "if [ {code} = 0 ]; then echo NN_WINDOW_GENERATION=7; exit 0; fi\n\
                     echo \"installer-window: the agent refused the window (ActionFailed), nothing armed: {mark} 1 shared writable mapping(s)\" >&2; exit {code}"
                ),
            );
            let stubs = "systemctl() { return 0; }\nnn_admin_help() { :; }\nagent_tree_window() { return 0; }\n\
                 nn_admin_knows() { :; }\nnn_accept_foreign() { :; }\nunder_our_scriptlet() { return 1; }\n\
                 script_is_packaged() { return 0; }\nclean_env_before_grant() { :; }\n\
                 nn_window_refused_advice() { :; }\nnn_record_window() { :; }";
            let out = Command::new("bash")
                .arg("-c")
                .arg(format!(
                    "set -uo pipefail\nBIN_DIR={bin}\nNN_SELF=t\nNN_SCRIPT_PATH=/x\nNN_WINDOW_INHERITED=0\nWINDOW_PATH=\"\"\n\
                     BPFFS_ROOT=/nonexistent\nNN_WINDOW_REFUSAL=stale; NN_WINDOW_REFUSAL_RC=5\n{stubs}\n{f}\n\
                     open_trusted_installer_window {d}/key; echo \"rc=$? kept_rc=$NN_WINDOW_REFUSAL_RC kept=[$NN_WINDOW_REFUSAL]\"",
                    bin = bin.display(),
                    d = dir.display()
                ))
                .output()
                .expect("bash runs");
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            if ok {
                assert!(
                    stdout.contains("rc=0 kept_rc=0 kept=[]"),
                    "{script}: {stdout}"
                );
            } else {
                assert!(
                    stdout.contains("rc=1 kept_rc=9 kept=["),
                    "{script}: {stdout}"
                );
                assert!(
                    stdout.contains(&mark),
                    "{script}: the refusal's words kept: {stdout}"
                );
            }
        }
    }
}

/// The fourth re-check of #685 (NEW-A, b), the whole run: an upgrade whose
/// new agent fails its health check and refuses the rollback's window once
/// for its lost-mapping count (a mapping call held across the handover)
/// asks once more and rolls back — never ROLLBACK INCOMPLETE for that
/// count; refused twice, or for another reason, it stops as before
/// (exit 4).
#[test]
fn a_rollback_asks_once_more_after_a_refusal_for_the_lost_mapping_count() {
    let mark = lost_count_mark();
    let lost = format!("{mark} 1 shared writable mapping(s) of a file opened for writing");
    for (case, refusals, why, completes) in [
        ("once", 1, lost.clone(), true),
        ("twice", 2, lost.clone(), false),
        (
            "other",
            1,
            "the census of the frozen code: refused".to_string(),
            false,
        ),
    ] {
        let lab = tree_lab(
            &format!("tree-rollback-lost-{case}"),
            true,
            Build {
                agent_fail: "health",
                ..NEW
            },
        );
        fs::write(lab.root.join("refuse-new"), refusals.to_string()).unwrap();
        fs::write(lab.root.join("refuse-why"), &why).unwrap();
        let r = lab.upgrade();
        assert_ne!(r.status, 0, "{case}: {r:#?}");
        assert!(r.stderr.contains("UPGRADE FAILED"), "{case}: {r:#?}");
        let w = lab.windows();
        let refused = w.matches("nn-admin window-run refused").count();
        if completes {
            assert_ne!(r.status, 4, "{case}: {r:#?}");
            assert!(!r.stderr.contains("ROLLBACK INCOMPLETE"), "{case}: {r:#?}");
            assert!(r.stderr.contains("asking once more"), "{case}: {r:#?}");
            assert!(r.stderr.contains(&why), "the refusal said: {r:#?}");
            assert_eq!(refused, 1, "{case}: {w}");
            assert!(
                w.contains("window-run 0.0.2 /bin/bash -p -c"),
                "{case}: {w}"
            );
            assert_eq!(lab.state("northnarrow-agent"), "active");
            assert_eq!(
                fs::read(lab.root.join("bin/northnarrow-agent")).unwrap(),
                fs::read(lab.case.join("old/target/release/northnarrow-agent")).unwrap()
            );
            assert!(lab.txn_entries().is_empty(), "{case}: {r:#?}");
        } else {
            assert_eq!(r.status, 4, "{case}: {r:#?}");
            assert!(r.stderr.contains("ROLLBACK INCOMPLETE"), "{case}: {r:#?}");
            assert_eq!(refused, if case == "twice" { 2 } else { 1 }, "{case}: {w}");
            assert_eq!(
                r.stderr.contains("asking once more"),
                case == "twice",
                "{case}: {r:#?}"
            );
        }
    }
}

/// The fourth re-check of #685 (its lab, alma9, systemd 252): a new
/// watchdog that does not start restarts forever (Restart=always, every
/// 2 s where systemd ignores RestartSteps=), each start pulling the agent's
/// (Wants=). The rollback holds its gate on our units from before the new
/// agent stands down (`window-stop`) until the previous units are loaded:
/// the agent the loop pulls in between does not start — the rollback
/// completes, the previous binaries back, no gate left.
#[test]
fn a_watchdog_restarting_forever_does_not_bring_the_new_agent_back_in_a_rollback() {
    let lab = tree_lab(
        "tree-rollback-restart-loop",
        true,
        Build {
            watchdog_fail: "start",
            ..NEW
        },
    );
    fs::write(lab.root.join("restart-loop"), "").unwrap();
    let r = lab.upgrade();
    assert_eq!(r.status, 3, "{r:#?}");
    assert!(r.stderr.contains("UPGRADE FAILED"), "{r:#?}");
    assert!(!r.stderr.contains("ROLLBACK INCOMPLETE"), "{r:#?}");
    let calls = fs::read_to_string(lab.root.join("calls")).unwrap();
    let pulled = calls
        .find("start gated northnarrow-agent")
        .unwrap_or_else(|| panic!("the loop pulled the agent: {calls}"));
    let window_run = calls.find("nn-admin window-run").unwrap();
    assert!(window_run < pulled, "{calls}");
    assert!(last_reload_gated(&calls), "{calls}");
    let w = lab.windows();
    assert!(
        w.lines().any(|l| l == "window-stop 0.0.2 7 gate=y"),
        "the gate before the new agent stands down: {w}"
    );
    assert_eq!(lab.state("northnarrow-agent"), "active");
    assert_eq!(lab.state("northnarrow-watchdog"), "active");
    for b in ["northnarrow-agent", "northnarrow-watchdog"] {
        assert_eq!(
            fs::read(lab.root.join("bin").join(b)).unwrap(),
            fs::read(lab.case.join("old/target/release").join(b)).unwrap(),
            "{b}"
        );
    }
    assert!(!lab.root.join("run/upgrade-rollback.lock").exists());
    assert!(lab.txn_entries().is_empty(), "{r:#?}");
}

/// The take-down looks at the units until they are quiet at one moment
/// (10 s at most): a new watchdog that does not start is restarted every
/// 2 s where systemd is older than 254, each start running its gate for a
/// moment — one look could fall on it (the lab of alma9, systemd 252).
#[test]
fn the_take_down_waits_for_a_moment_between_the_watchdog_s_restarts() {
    let dir = case_dir("take-down-quiet");
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("pins")).unwrap();
    for b in ["northnarrow-agent", "northnarrow-watchdog", "nn-admin"] {
        fs::write(dir.join("bin").join(b), b).unwrap();
    }
    fs::write(dir.join("up.northnarrow-agent"), "").unwrap();
    let script = format!(
        "set -uo pipefail\nT=$1\nBIN_DIR=$T/bin\nBPFFS_ROOT=$T/pins\nWINDOW_PATH=\n\
         c() {{ echo \"$*\" >> \"$T/calls\"; }}\n\
         systemctl() {{ [ \"$1\" = is-active ] && [ -e \"$T/up.northnarrow-agent\" ]; }}\n\
         read_own_prog_ids() {{ echo 17; }}\ntxn_lock() {{ c lock; }}\n\
         txn_new_window() {{ c window; WINDOW_PATH=window-run; rm -f \"$T/up.northnarrow-agent\"; }}\n\
         nn_unit_has_procs() {{ [ \"$1\" = northnarrow-watchdog ] || return 1; n=$(cat \"$T/looks\" 2>/dev/null || echo 0); echo $((n + 1)) > \"$T/looks\"; [ \"$n\" -lt 3 ]; }}\n\
         purge_pin_root() {{ c purge; rm -rf -- \"$BPFFS_ROOT\"; }}\n\
         wait_own_programs_unloaded() {{ c wait; return 0; }}\n\
         {}\n{}\ntxn_take_down_new; echo rc=$?\n",
        shell_fn("deploy/install.sh", "txn_units_quiet"),
        shell_fn("deploy/install.sh", "txn_take_down_new"),
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .output()
        .unwrap();
    let out =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.contains("rc=0"), "{out}");
    let looks: u32 = fs::read_to_string(dir.join("looks"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(looks, 4, "busy three times, then quiet: {out}");
}

/// The same on the take-down's other paths (a package's scriptlet: the
/// window of this script's tree): the gate is there before the units'
/// stop, and the agent the loop pulls after the pins' removal does not
/// start.
#[test]
fn the_take_down_holds_the_gate_before_the_units_stop_and_the_pins_go() {
    let dir = case_dir("take-down-gate");
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("pins")).unwrap();
    for b in ["northnarrow-agent", "northnarrow-watchdog", "nn-admin"] {
        fs::write(dir.join("bin").join(b), b).unwrap();
    }
    for u in ["northnarrow-agent", "northnarrow-watchdog"] {
        fs::write(dir.join(format!("up.{u}")), "").unwrap();
    }
    let script = format!(
        "set -uo pipefail\nT=$1\nBIN_DIR=$T/bin\nBPFFS_ROOT=$T/pins\nWINDOW_PATH=\nNN_SELF=install.sh\n\
         RUN_DIR=$T/run\nROLLBACK_LOCK=$T/run/upgrade-rollback.lock\n\
         c() {{ echo \"$*\" >> \"$T/calls\"; }}\n\
         systemctl() {{ [ \"$1\" = is-active ] && [ -e \"$T/up.northnarrow-agent\" ]; }}\n\
         read_own_prog_ids() {{ echo 17; }}\n\
         txn_new_window() {{ c window; WINDOW_PATH=tree; }}\n\
         nn_unit_has_procs() {{ [ -e \"$T/up.$1\" ]; }}\n\
         stop_nn_units() {{ c stop \"$([ -d \"$ROLLBACK_LOCK\" ] && echo gated)\"; rm -f \"$T\"/up.*; }}\n\
         purge_pin_root() {{ c purge; rm -rf -- \"$BPFFS_ROOT\"; }}\n\
         wait_own_programs_unloaded() {{ c wait; [ -e \"$ROLLBACK_LOCK\" ] || : > \"$T/up.northnarrow-agent\"; return 0; }}\n\
         {}\n{}\n{}\ntxn_take_down_new; echo rc=$?\n",
        block("deploy/install.sh", "rollback_lock"),
        shell_fn("deploy/install.sh", "txn_units_quiet"),
        shell_fn("deploy/install.sh", "txn_take_down_new"),
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .output()
        .unwrap();
    let out =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.contains("rc=0"), "{out}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        ["window", "stop gated", "purge", "wait"],
        "{out}"
    );
    assert!(!dir.join("up.northnarrow-agent").exists(), "{out}");
    assert!(dir.join("run/upgrade-rollback.lock").is_dir(), "{out}");
}

/// Named (row 1, the fallback, the whole run): an upgrade from a release
/// whose nn-admin predates the window per process tree (v0.1.1-alpha's
/// kind) uses its deprecated host-wide window, says so once, records it,
/// and commits.
#[test]
fn an_upgrade_from_an_agent_without_the_tree_window_uses_its_host_wide_window() {
    let lab = tree_lab("tree-from-old", false, NEW);
    let r = lab.upgrade();
    assert_eq!(r.status, 0, "{r:#?}");
    let w = lab.windows();
    assert_eq!(w.lines().collect::<Vec<_>>(), ["host-wide 0.0.1"], "{w}");
    assert_eq!(
        r.stdout
            .matches("predates the window per process tree: using its deprecated host-wide window")
            .count(),
        1,
        "{r:#?}"
    );
    assert!(
        lab.logged().contains("trusted-installer window: host-wide"),
        "{}",
        lab.logged()
    );
    assert_eq!(
        started(&r, "northnarrow-agent"),
        ["northnarrow-agent 0.0.2"]
    );
}

/// Named (row 1, the stale pins): a run again under window-run after its
/// first run started the installed agent for the window (its pins outlive
/// it) stops that agent and does not restart it — nor list it for the
/// package's restart.
#[test]
fn a_run_again_after_starting_the_agent_for_the_window_does_not_restart_it() {
    for mode in ["full", "stop"] {
        let host = Host::new(
            &format!("tree-started-for-window-{mode}"),
            &["northnarrow-agent"],
            true,
            false,
        );
        host.tree_admin();
        fs::write(host.dir.join("tree-window"), "").unwrap();
        host.set_env("NN_WINDOW_GENERATION", "12");
        // (the fix round of #658: the marker names the started agent's main pid)
        host.set_env("NN_STARTED_FOR_WINDOW", "4242");
        let r = host.install(mode, false, Some("key-role"));
        assert_eq!(r.status, 0, "{mode}: {r:#?}");
        assert!(r.stdout.contains("RESULT restart=[]"), "{mode}: {r:#?}");
        // (the re-check 2 of #689, PE-1) the gate over the stop is the
        // script's own, lifted after its switch: a package's stop takes none
        assert_eq!(
            host.dir.join("run/upgrade-rollback.lock").is_dir(),
            mode == "full",
            "{mode}"
        );
        assert_eq!(host.file("stop-gen"), "12\n", "{mode}");
        assert_eq!(host.file("pkg-restart"), "", "{mode}");
        if mode == "full" {
            assert!(r.stdout.contains("started only for the window"), "{r:#?}");
        }
        // outside a window it handed on, the variable means nothing
        let host = Host::new(
            &format!("tree-started-no-window-{mode}"),
            &["northnarrow-agent"],
            true,
            false,
        );
        host.set_env("NN_STARTED_FOR_WINDOW", "4242");
        let r = host.install(mode, mode == "full", Some("key-role"));
        assert!(
            r.stdout.contains("RESULT restart=[northnarrow-agent]"),
            "{mode}: {r:#?}"
        );
        // the fix round of #658 (item 7): inside a window, a marker that is
        // not the running agent's main pid is ignored, said
        let host = Host::new(
            &format!("tree-started-forged-{mode}"),
            &["northnarrow-agent"],
            true,
            false,
        );
        host.tree_admin();
        fs::write(host.dir.join("tree-window"), "").unwrap();
        host.set_env("NN_WINDOW_GENERATION", "12");
        host.set_env("NN_STARTED_FOR_WINDOW", "1");
        let r = host.install(mode, mode == "full", Some("key-role"));
        assert!(
            r.stdout.contains("RESULT restart=[northnarrow-agent]")
                && r.stderr.contains(
                    "ignoring NN_STARTED_FOR_WINDOW=1: not the running agent's main pid (4242)"
                ),
            "{mode}: {r:#?}"
        );
    }
}

/// Named (the run again's guard): the run under window-run that was given
/// no window number refuses instead of running again under window-run —
/// never a loop of windows.
#[test]
fn a_run_under_window_run_without_its_window_number_never_runs_again() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("tree-window-run-again", &both, true, true);
    host.tree_admin();
    host.set_env("NN_WINDOW_RUN_AGAIN", "1");
    let r = host.install("full", true, Some("key-role"));
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("it was given no window number"), "{r:#?}");
    assert!(!host.dir.join("window-run.args").exists(), "{r:#?}");
    assert_eq!(host.file("state.northnarrow-agent"), "active\n");
}

/// Named (row 1): a window `installer-window` reports without its number
/// is no window the script can use: refused, nothing stopped.
#[test]
fn a_window_without_its_number_stops_nothing() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("tree-no-generation", &both, true, true);
    host.tree_admin();
    host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
    fs::write(host.dir.join("no-gen"), "").unwrap();
    let r = host.install("stop", false, Some("key-role"));
    assert_ne!(r.status, 0, "{r:#?}");
    assert!(r.stderr.contains("printed no window number"), "{r:#?}");
    assert!(!host.dir.join("stop-gen").exists());
    assert_eq!(host.file("state.northnarrow-agent"), "active\n");
}

/// Named (row 5, uninstall.sh): inside `nn-admin window-run` with no key of
/// its own, uninstall.sh uses that window: each link leased, then the
/// controlled stop with the window's number.
#[test]
fn uninstall_inside_window_run_uses_that_window() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("tree-uninstall-inherited", &both, true, false);
    host.tree_admin();
    host.links();
    fs::write(host.dir.join("tree-window"), "").unwrap();
    host.set_env("NN_WINDOW_GENERATION", "12");
    let r = host.uninstall(false, None);
    assert_eq!(r.status, 0, "{r:#?}");
    assert_eq!(host.file("stop-gen"), "12\n");
    assert!(
        r.calls
            .iter()
            .any(|c| c.starts_with("nn-admin window-lease --link")),
        "{r:#?}"
    );
    assert_eq!(host.file("enabled.northnarrow-agent"), "disabled\n");
    assert!(
        !r.calls
            .iter()
            .any(|c| c.contains("installer-window") || c.contains("window-run"))
    );
}

// ── the fix round of #658 ────────────────────────────────────────────────

/// The fix round of #658 (item 2, adversarial #1/#2): the host-wide window
/// is asked only of a running agent that provably lacks the window per
/// process tree. An nn-admin whose help fails or is empty, a running agent
/// whose pin root cannot be read, or a newer agent beside an older nn-admin
/// stops the run with what to do — no grant of any kind, nothing stopped.
#[test]
fn the_window_never_falls_back_to_host_wide_when_it_cannot_be_told() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    for (case, want) in [
        (
            "help-fails",
            "--help failed (exit 1) or printed no command list",
        ),
        (
            "help-empty",
            "--help failed (exit 0) or printed no command list",
        ),
        // a list, but a failing exit: not trusted either
        (
            "help-rc",
            "--help failed (exit 3) or printed no command list",
        ),
        ("no-pins", "cannot be told"),
        ("empty-pins", "cannot be told"),
        ("old-admin", "has no installer-window"),
    ] {
        let host = Host::new(&format!("told-{case}"), &both, case != "no-pins", true);
        match case {
            // v0.1.1-alpha's nn-admin (Host::new's) beside an agent that
            // pins the window's member map
            "old-admin" => fs::write(host.dir.join("pins/TREE_MEMBERS"), "").unwrap(),
            "no-pins" => host.tree_admin(),
            // a pin root with nothing in it proves nothing
            "empty-pins" => {
                host.tree_admin();
                fs::remove_file(host.dir.join("pins/TREE_MEMBERS")).unwrap();
                fs::remove_dir_all(host.dir.join("pins/maps")).unwrap();
            }
            _ => {
                host.tree_admin();
                fs::write(host.dir.join(case), "").unwrap();
            }
        }
        for r in [
            host.install("full", true, Some("key-role")),
            host.uninstall(false, Some("key-role")),
        ] {
            assert_eq!(r.status, 1, "{case}: {r:#?}");
            assert!(r.stderr.contains(want), "{case}: {r:#?}");
            assert!(
                r.stderr.contains("never the host-wide one instead")
                    || r.stderr.contains("install the release's nn-admin"),
                "{case}: {r:#?}"
            );
            assert_eq!(r.called(GRANT), 0, "{case}: {r:#?}");
            assert!(
                !r.calls.iter().any(|c| c.contains("installer-window")
                    || c.contains("window-run")
                    || c.contains("window-stop")),
                "{case}: {r:#?}"
            );
            assert_eq!(host.file("state.northnarrow-agent"), "active\n", "{case}");
        }
    }
    // the decision reads the running agent's pin root, not the help: an
    // old agent (no TREE_MEMBERS) beside a newer nn-admin gets its
    // host-wide window, said and recorded
    let host = Host::new("told-old-agent", &both, true, true);
    host.tree_admin();
    fs::remove_file(host.dir.join("pins/TREE_MEMBERS")).unwrap();
    let r = host.install("stop", false, Some("key-role"));
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        r.stdout
            .contains("the running agent predates the window per process tree"),
        "{r:#?}"
    );
    assert_eq!(host.file("windows"), "host-wide\n");
    assert!(
        host.file("logged")
            .contains("trusted-installer window: host-wide")
    );
}

/// The fix round of #658 (item 3, adversarial #3): a window --for-package is
/// the package manager's whole tree, so our scriptlet closes it at its own
/// end on every exit path — a refused stop leaves it open with the agent
/// running: closed through the agent's controlled restart, said and
/// recorded; after a stop it went with the agent; a script root's window
/// (it ends with the script) is not touched.
#[test]
fn our_package_window_is_closed_when_its_scriptlet_ends() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    for (case, refused, scriptlet, restarts) in [
        ("refused", true, true, true),
        ("stopped", false, true, false),
        ("script-root", true, false, false),
    ] {
        let host = Host::new(&format!("pkg-close-{case}"), &both, true, true);
        host.tree_admin();
        if refused {
            fs::write(host.dir.join("stop-refused"), "").unwrap();
        }
        let extra = if scriptlet {
            host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
            String::new()
        } else {
            write_exec(
                &host.dir.join("stub/dpkg-query"),
                "echo \"northnarrow: $3\"",
            );
            "NN_SCRIPT_PATH=/usr/share/northnarrow/deploy/install.sh".to_string()
        };
        let r = host.install_with(
            "stop",
            false,
            Some("key-role"),
            "$T/bin/northnarrow-agent",
            &extra,
        );
        assert_eq!(r.status, i32::from(refused), "{case}: {r:#?}");
        assert_eq!(
            r.calls
                .iter()
                .any(|c| c == "nn-admin window-stop --restart"),
            restarts,
            "{case}: {r:#?}"
        );
        if restarts {
            assert!(
                r.stdout
                    .contains("the package window 5 is closed: the agent restarts"),
                "{r:#?}"
            );
            assert!(
                host.file("logged")
                    .contains("window 5 closed at the scriptlet's end")
            );
            assert!(!host.dir.join("tree-window").exists());
        }
    }
    // a window the agent already closed: said, nothing else asked
    let host = Host::new("pkg-close-gone", &both, true, true);
    host.tree_admin();
    host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
    let blk = block("deploy/install.sh", "tree_window");
    let r = host.run(
        &format!(
            "BIN_DIR=$T/bin; NN_SELF=install.sh\n{}\n{blk}",
            shell_fn("deploy/install.sh", "nn_unit_has_procs")
        ),
        "NN_PKG_WINDOW=1; NN_WINDOW_GENERATION=5; close_package_window",
    );
    assert!(
        r.stdout.contains("the package window 5 is already closed"),
        "{r:#?}"
    );
}

/// Re-check of #658 (P3-1): uninstall.sh's own EXIT trap closes the
/// `--for-package` window it opened, like install.sh's: a refused controlled
/// stop leaves the window open with the agent running, and the trap asks
/// the agent's controlled restart to close it, said and recorded.
#[test]
fn uninstall_closes_its_own_package_window_when_it_ends() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("pkg-close-uninstall", &both, true, true);
    host.tree_admin();
    host.links();
    fs::write(host.dir.join("stop-refused"), "").unwrap();
    host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
    let r = host.uninstall_with(
        false,
        Some("key-role"),
        "NN_SCRIPT_PATH=/usr/share/northnarrow/deploy/uninstall.sh",
    );
    assert_ne!(r.status, 0, "{r:#?}");
    assert!(
        r.calls
            .iter()
            .any(|c| c == "nn-admin window-stop --restart"),
        "{r:#?}"
    );
    assert!(
        r.stdout
            .contains("the package window 5 is closed: the agent restarts"),
        "{r:#?}"
    );
    assert!(
        host.file("logged")
            .contains("window 5 closed at the scriptlet's end"),
        "{r:#?}"
    );
}

/// Re-check of #658 (P3-5): the package hooks honour `PKG_RESTART_FILE` and
/// `BPFFS_ROOT` only off root (the test harness); on a real host (root) the
/// environment cannot redirect them. Checked on the text of every hook.
#[test]
fn the_package_hooks_ignore_the_test_knobs_as_root() {
    for hook in ["preinst", "prerm", "postinst", "postrm"] {
        let t = read(&format!("deploy/release/pkg/{hook}.sh"));
        for line in t.lines().filter(|l| l.contains("PKG_RESTART_FILE")) {
            let l = line.trim_start();
            if l.starts_with('#') {
                continue;
            }
            assert!(l.starts_with("[ \"$(id -u)\" = 0 ] ||"), "{hook}: {line}");
        }
    }
    let prerm = read("deploy/release/pkg/prerm.sh");
    assert!(
        prerm.contains("[ \"$(id -u)\" = 0 ] || { pins=${BPFFS_ROOT:-$pins};"),
        "{prerm}"
    );
    assert!(!prerm.contains("\"${BPFFS_ROOT:-"), "{prerm}");
    // and run: as root's stand-in (a stub `id` printing 0) the knobs are ignored
    let dir = std::env::temp_dir().join(format!("nn-hook-root-{}", std::process::id()));
    let stub = dir.join("stub");
    fs::create_dir_all(&stub).unwrap();
    write_exec(&stub.join("id"), "echo 0");
    let run = |hook: &str, body: &str| {
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "{}\n{body}",
                block(&format!("deploy/release/pkg/{hook}.sh"), "restart_stopped")
            ))
            .env("PATH", format!("{}:/usr/bin:/bin", stub.display()))
            .env("PKG_RESTART_FILE", dir.join("elsewhere"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    for hook in ["preinst", "prerm", "postinst", "postrm"] {
        let o = run(hook, "set -x; restart_stopped 2>&1; echo \"list=$list\"");
        assert!(
            o.contains("list=/run/northnarrow-pkg-restart"),
            "{hook}: {o}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Re-check of #658 (P3-4): NN_ACCEPT_FOREIGN is split on blanks without
/// globbing; each entry must be exactly 64 hex characters, else the window
/// is refused with a clear message. A `*` is never expanded to file names.
#[test]
fn accept_foreign_entries_are_exact_digests_and_never_globbed() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let a = "a".repeat(64);
    let host = Host::new("foreign-glob", &both, true, true);
    // a file named like a digest is in the directory the run starts in
    // (alone in its directory: a glob there expands to that name only)
    fs::create_dir_all(host.dir.join("g")).unwrap();
    fs::write(host.dir.join("g").join("b".repeat(64)), "").unwrap();
    let blk = shell_fn("deploy/install.sh", "nn_accept_foreign");
    for (case, value, ok) in [
        ("glob", "*".to_string(), false),
        ("short", "abc".to_string(), false),
        ("long", "a".repeat(65), false),
        ("good-then-glob", format!("{a} *"), false),
        ("good", a.clone(), true),
    ] {
        let r = host.run(
            &format!("cd $T/g; NN_SELF=install.sh; NN_ACCEPT_FOREIGN='{value}'\n{blk}"),
            "rc=0; nn_accept_foreign || rc=$?; echo \"RC=$rc N=${#NN_ACCEPT[@]}\"",
        );
        if ok {
            assert!(r.stdout.contains("RC=0 N=2"), "{case}: {r:#?}");
        } else {
            assert!(r.stdout.contains("RC=1"), "{case}: {r:#?}");
            assert!(
                r.stderr
                    .contains("is not a SHA-256 (64 hex characters): no window"),
                "{case}: {r:#?}"
            );
            // never the name of a file the glob would have matched
            assert!(!r.stderr.contains(&"b".repeat(64)), "{case}: {r:#?}");
        }
    }
}

/// The fix round of #658 (item 4): NN_ACCEPT_FOREIGN's digests reach the
/// window (`--accept-foreign` each, on installer-window and on the
/// window-run re-run), each named in the run's output and its record; one
/// that is not a SHA-256 refuses the window, nothing asked.
#[test]
fn accepted_foreign_digests_reach_the_window_and_are_named() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let (a, b) = ("a".repeat(64), "B".repeat(64));
    let host = Host::new("foreign-accepted", &both, true, true);
    host.tree_admin();
    host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
    host.set_env("NN_ACCEPT_FOREIGN", &format!("{a} {b}"));
    let r = host.install("stop", false, Some("key-role"));
    assert_eq!(r.status, 0, "{r:#?}");
    let call = r
        .calls
        .iter()
        .find(|c| c.starts_with("nn-admin installer-window"))
        .expect("the window");
    assert!(
        call.ends_with(&format!(
            "--for-package --accept-foreign {a} --accept-foreign {b}"
        )),
        "{call}"
    );
    for d in [&a, &b] {
        assert!(
            r.stdout.contains(&format!(
                "accepting the foreign file with sha256 {d} (NN_ACCEPT_FOREIGN"
            )),
            "{r:#?}"
        );
    }
    assert!(
        host.file("logged")
            .contains(&format!("accepted foreign: {a} {b}"))
    );
    // a copy no package vouches for: the window-run re-run carries them
    let host = Host::new("foreign-window-run", &both, true, true);
    host.tree_admin();
    host.set_env("NN_ACCEPT_FOREIGN", &a);
    let r = host.install("full", true, Some("key-role"));
    let args = host.file("window-run.args");
    assert!(
        args.contains(&format!("--accept-foreign\n{a}\n--\n")),
        "{args} {r:#?}"
    );
    assert!(args.contains(&format!("NN_ACCEPT_FOREIGN={a}")), "{args}");
    // not a digest: refused before any window
    let host = Host::new("foreign-bad", &both, true, true);
    host.tree_admin();
    host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
    host.set_env("NN_ACCEPT_FOREIGN", "abc");
    let r = host.install("stop", false, Some("key-role"));
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("'abc' is not a SHA-256"), "{r:#?}");
    assert!(
        !r.calls.iter().any(|c| c.contains("installer-window")),
        "{r:#?}"
    );
}

/// The fix round of #658 (item 1, the review's messages): a refused window
/// says what to do for its reason — the key's role, another package
/// transaction, a foreign file (NN_ACCEPT_FOREIGN) — and no longer blames
/// the key for every refusal.
#[test]
fn a_refused_window_says_what_to_do_for_its_reason() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    for (case, key, reason, advice) in [
        (
            "role",
            "key-norole",
            None,
            "the key needs the trusted-installer role",
        ),
        (
            "locked",
            "key-role",
            Some(
                "a package transaction is running (pid 9, unattended-upgr, holding /var/lib/dpkg/lock-frontend): wait for it to end",
            ),
            "another package transaction holds the package manager's lock: wait for it to end",
        ),
        (
            "foreign",
            "key-role",
            Some("foreign code before the window: /etc/apt/apt.conf.d/99x (sha256 00)"),
            "NN_ACCEPT_FOREIGN=\"<its sha256> ...\"",
        ),
        (
            "other",
            "key-role",
            Some("the window 4 is open"),
            "says what each refusal needs",
        ),
    ] {
        let host = Host::new(&format!("refused-{case}"), &both, true, true);
        host.tree_admin();
        host.set_env("DPKG_MAINTSCRIPT_PACKAGE", "northnarrow");
        if let Some(why) = reason {
            fs::write(host.dir.join("refuse-window"), why).unwrap();
        }
        let r = host.install("stop", false, Some(key));
        assert_eq!(r.status, 1, "{case}: {r:#?}");
        assert!(
            r.stderr.contains("the window was REFUSED"),
            "{case}: {r:#?}"
        );
        assert!(r.stderr.contains(advice), "{case}: {r:#?}");
        if case != "role" {
            assert!(
                !r.stderr.contains("needs the trusted-installer role"),
                "{case}: {r:#?}"
            );
        }
        if let Some(why) = reason {
            assert!(
                r.stderr.contains(why),
                "{case}: the agent's reason shown: {r:#?}"
            );
        }
    }
    // the package hooks: the advice fits what was given (a key, or none)
    for hook in ["preinst", "prerm"] {
        let text = read(&format!("deploy/release/pkg/{hook}.sh"));
        assert!(
            text.contains("if [ -n \"${NN_GRANT_KEY:-}\" ]; then"),
            "{hook}"
        );
        assert!(text.contains("fix what the reason above names"), "{hook}");
        assert!(
            text.contains("window-run --key <admin.key> -- <package command>"),
            "{hook}"
        );
    }
}

/// The fix round of #658 (item 5, the review's P3-4, adversarial #15): the
/// pre-removal and pre-unpack hooks start again the units the run stopped
/// when it fails afterwards (rpm runs no abort hook), and the pre-removal
/// hook keeps the restart list until the pins' re-check passes.
#[test]
fn the_package_hooks_start_the_stopped_agent_again_on_a_failure() {
    let dir = case_dir("hooks-restart");
    let stub = dir.join("stub");
    fs::create_dir_all(&stub).unwrap();
    write_exec(
        &stub.join("systemctl"),
        r#"echo "systemctl $*" >> "$NN_TEST_DIR/calls"
case "$1" in is-active) echo active ;; esac
exit 0"#,
    );
    write_exec(&stub.join("sleep"), "exit 0");
    write_exec(&stub.join("logger"), "exit 0");
    for (case, rc, pins) in [
        ("fails", 1, false),
        ("pins-left", 0, true),
        ("ok", 0, false),
    ] {
        write_exec(&dir.join("install.sh"), &format!("exit {rc}"));
        let prerm = read("deploy/release/pkg/prerm.sh").replace(
            "/usr/share/northnarrow/deploy/install.sh",
            &dir.join("install.sh").display().to_string(),
        );
        let _ = fs::remove_file(dir.join("calls"));
        fs::write(
            dir.join("restart"),
            "northnarrow-agent\nnorthnarrow-watchdog\n",
        )
        .unwrap();
        let root = dir.join("pins");
        let _ = fs::remove_dir_all(&root);
        if pins {
            fs::create_dir_all(&root).unwrap();
        }
        let out = Command::new("sh")
            .arg("-c")
            .arg(&prerm)
            .arg("prerm")
            .arg("remove")
            .env("PATH", format!("{}:/usr/bin:/bin", stub.display()))
            .env("NN_TEST_DIR", &dir)
            .env("BPFFS_ROOT", &root)
            .env("PKG_RESTART_FILE", dir.join("restart"))
            .output()
            .unwrap();
        let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
        let ok = case == "ok";
        assert_eq!(out.status.success(), ok, "{case}: {out:?}");
        assert_eq!(
            calls.contains("systemctl start northnarrow-agent.service"),
            !ok,
            "{case}: {calls}"
        );
        assert_eq!(calls.contains("systemctl disable"), ok, "{case}: {calls}");
        // the list goes once the units run again, or once the removal is sure
        assert!(!dir.join("restart").exists(), "{case}");
    }
    let preinst = read("deploy/release/pkg/preinst.sh");
    let fail = preinst.find("if [ \"$rc\" -ne 0 ]; then").unwrap();
    assert!(
        preinst[fail..].contains("    restart_stopped || true\n"),
        "{preinst}"
    );
    for hook in ["preinst", "prerm", "postinst", "postrm"] {
        assert_eq!(
            block(&format!("deploy/release/pkg/{hook}.sh"), "restart_stopped"),
            block("deploy/release/pkg/postinst.sh", "restart_stopped"),
            "{hook}"
        );
    }
}

/// The fix round of #658 (item 5, adversarial #14): between the disable
/// and the controlled stop any exit — a failure, a signal — enables the
/// units again, read back; a run that finds them running but not enabled
/// (one killed there) says so and finishes the removal.
#[test]
fn an_uninstall_stopped_between_disable_and_stop_enables_the_units_again() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let host = Host::new("tree-uninstall-term", &both, true, true);
    host.tree_admin();
    host.links();
    write_exec(
        &host.dir.join("stub/dpkg-query"),
        "echo \"northnarrow: $3\"",
    );
    // the stop is where a SIGTERM reaches the script
    let admin = fs::read_to_string(host.dir.join("bin/nn-admin")).unwrap().replace(
        "    window-stop)\n",
        "    window-stop)\n        [ -e \"$T/term-at-stop\" ] && { kill -TERM \"$PPID\"; sleep 1; exit 9; }\n",
    );
    write_exec(
        &host.dir.join("bin/nn-admin"),
        admin.trim_start_matches("#!/bin/sh\n"),
    );
    fs::write(host.dir.join("term-at-stop"), "").unwrap();
    let r = host.uninstall_with(
        false,
        Some("key-role"),
        "NN_SCRIPT_PATH=/usr/share/northnarrow/deploy/uninstall.sh",
    );
    assert_eq!(r.status, 143, "{r:#?}");
    assert!(
        r.calls.iter().any(|c| c == "systemctl enable northnarrow-watchdog.service northnarrow-agent.service"),
        "{r:#?}"
    );
    for u in both {
        assert_eq!(
            host.file(&format!("enabled.{u}")),
            "enabled\n",
            "{u}: {r:#?}"
        );
    }
    assert!(r.stderr.contains("enabled again"), "{r:#?}");
    // killed there (no trap ran): running, not enabled — the next run says so
    let host = Host::new("tree-uninstall-after-kill", &both, true, true);
    host.tree_admin();
    host.links();
    write_exec(
        &host.dir.join("stub/dpkg-query"),
        "echo \"northnarrow: $3\"",
    );
    for u in both {
        fs::write(host.dir.join(format!("enabled.{u}")), "disabled\n").unwrap();
    }
    let r = host.uninstall_with(
        false,
        Some("key-role"),
        "NN_SCRIPT_PATH=/usr/share/northnarrow/deploy/uninstall.sh",
    );
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        r.stderr
            .contains("northnarrow-agent runs but is not enabled (an interrupted removal"),
        "{r:#?}"
    );
    assert_eq!(host.file("stop-gen"), "5\n", "the removal goes on: {r:#?}");
    // an enable that does not take is said, with the command to run
    let host = Host::new("tree-uninstall-enable-fails", &both, true, true);
    host.tree_admin();
    host.links();
    write_exec(
        &host.dir.join("stub/dpkg-query"),
        "echo \"northnarrow: $3\"",
    );
    fs::write(host.dir.join("stop-refused"), "").unwrap();
    fs::write(host.dir.join("enable-fails"), "").unwrap();
    let r = host.uninstall_with(
        false,
        Some("key-role"),
        "NN_SCRIPT_PATH=/usr/share/northnarrow/deploy/uninstall.sh",
    );
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        r.stderr
            .contains("could NOT be enabled again: the next boot starts no agent"),
        "{r:#?}"
    );
    assert!(!r.stderr.contains("enabled again.\n"), "{r:#?}");
    // the review of #658 (P3-3): inside window-run with both units already
    // stopped (the pre-removal hook's work) no lease nor stop is asked
    let host = Host::new("tree-uninstall-nothing-runs", &[], false, false);
    host.tree_admin();
    host.links();
    fs::write(host.dir.join("tree-window"), "").unwrap();
    host.set_env("NN_WINDOW_GENERATION", "12");
    let r = host.uninstall(true, None);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        r.stdout
            .contains("are not running: no controlled stop to ask"),
        "{r:#?}"
    );
    assert!(
        !r.calls
            .iter()
            .any(|c| c.contains("window-lease") || c.contains("window-stop")),
        "{r:#?}"
    );
    assert!(!r.stderr.contains("refused its controlled stop"), "{r:#?}");
}

/// The fix round of #658 (item 6, adversarial #12/#13): each link systemd
/// itself names for the unit (its dry run: an Alias= too) is leased; a
/// lease the agent refuses keeps that unit enabled and running, fails the
/// run and stops nothing; a disable that does not take is said.
#[test]
fn a_refused_lease_keeps_the_unit_enabled_and_fails_the_run() {
    let both = ["northnarrow-agent", "northnarrow-watchdog"];
    let blk = block("deploy/uninstall.sh", "tree_window");
    // an Alias= link beside the WantedBy= one: both leased
    let host = Host::new("lease-alias", &both, true, false);
    host.tree_admin();
    host.links();
    let alias = host.dir.join("links/northnarrow-agent-alias.service");
    std::os::unix::fs::symlink("/etc/systemd/system/northnarrow-agent.service", &alias).unwrap();
    fs::write(host.dir.join("tree-window"), "").unwrap();
    let r = host.run(
        &format!("BIN_DIR=$T/bin; ENABLE_LINK_ROOT=$T/links; NN_SELF=uninstall.sh\n{blk}\nWINDOW_PATH=tree"),
        "disable_nn_unit northnarrow-agent",
    );
    assert_eq!(r.status, 0, "{r:#?}");
    let t = host.dir.display();
    assert_eq!(
        host.file("leased"),
        format!(
            "{t}/links/multi-user.target.wants/northnarrow-agent.service\n{t}/links/northnarrow-agent-alias.service\n"
        ),
        "{r:#?}"
    );
    // refused: left enabled, 1, no disable asked
    let host = Host::new("lease-refused", &both, true, false);
    host.tree_admin();
    host.links();
    fs::write(host.dir.join("tree-window"), "").unwrap();
    fs::write(host.dir.join("lease-refused"), "").unwrap();
    let r = host.run(
        &format!("BIN_DIR=$T/bin; ENABLE_LINK_ROOT=$T/links; NN_SELF=uninstall.sh\n{blk}\nWINDOW_PATH=tree"),
        "disable_nn_unit northnarrow-agent || echo \"RESULT rc=$?\"",
    );
    assert!(r.stdout.contains("RESULT rc=1"), "{r:#?}");
    assert!(
        r.stderr.contains("northnarrow-agent.service left enabled"),
        "{r:#?}"
    );
    assert_eq!(
        r.called("systemctl disable northnarrow-agent.service"),
        0,
        "{r:#?}"
    );
    // the whole uninstall: fails before the stop, both units enabled and running
    let host = Host::new("lease-refused-uninstall", &both, true, true);
    host.tree_admin();
    host.links();
    write_exec(
        &host.dir.join("stub/dpkg-query"),
        "echo \"northnarrow: $3\"",
    );
    fs::write(host.dir.join("lease-refused"), "").unwrap();
    let r = host.uninstall_with(
        false,
        Some("key-role"),
        "NN_SCRIPT_PATH=/usr/share/northnarrow/deploy/uninstall.sh",
    );
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        !r.calls
            .iter()
            .any(|c| c.starts_with("nn-admin window-stop")),
        "{r:#?}"
    );
    for u in both {
        assert_ne!(
            host.file(&format!("enabled.{u}")),
            "disabled\n",
            "{u}: {r:#?}"
        );
        assert_eq!(host.file(&format!("state.{u}")), "active\n", "{u}");
    }
    assert!(host.pins_left());
    // enabled, but systemd names no link to lease: left enabled, 1, no disable
    let host = Host::new("lease-no-link", &both, true, false);
    host.tree_admin();
    fs::write(host.dir.join("tree-window"), "").unwrap();
    let r = host.run(
        &format!("BIN_DIR=$T/bin; ENABLE_LINK_ROOT=$T/links; NN_SELF=uninstall.sh\n{blk}\nWINDOW_PATH=tree"),
        "disable_nn_unit northnarrow-agent || echo \"RESULT rc=$?\"",
    );
    assert!(r.stdout.contains("RESULT rc=1"), "{r:#?}");
    assert!(
        r.stderr
            .contains("systemd names no enablement link of northnarrow-agent.service"),
        "{r:#?}"
    );
    assert_eq!(
        r.called("systemctl disable northnarrow-agent.service"),
        0,
        "{r:#?}"
    );
    // a disable that does not take: said, 1
    let host = Host::new("lease-disable-fails", &both, true, false);
    host.tree_admin();
    host.links();
    fs::write(host.dir.join("tree-window"), "").unwrap();
    fs::write(host.dir.join("disable-fails"), "").unwrap();
    let r = host.run(
        &format!("BIN_DIR=$T/bin; ENABLE_LINK_ROOT=$T/links; NN_SELF=uninstall.sh\n{blk}\nWINDOW_PATH=tree"),
        "disable_nn_unit northnarrow-agent || echo \"RESULT rc=$?\"",
    );
    assert!(r.stdout.contains("RESULT rc=1"), "{r:#?}");
    assert!(
        r.stderr.contains("still enabled after its disable"),
        "{r:#?}"
    );
    // PID 1's view: every target that wants or requires the unit, its
    // aliases; only the links that are there; never systemd's dry run (on
    // systemd 255 it removes the links)
    let host = Host::new("lease-pid1-view", &both, false, false);
    for l in [
        "a.target.wants/x.service",
        "c.target.requires/x.service",
        "x-alias.service",
    ] {
        let p = host.dir.join("links").join(l);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/etc/systemd/system/x.service", &p).unwrap();
    }
    write_exec(
        &host.dir.join("stub/systemctl"),
        r#"echo "systemctl $*" >> "$NN_TEST_DIR/calls"
case "$3" in
    WantedBy) echo "a.target b.target" ;;
    RequiredBy) echo "c.target" ;;
    Names) echo "x.service x-alias.service y-alias.service" ;;
esac"#,
    );
    let r = host.run(
        &format!("ENABLE_LINK_ROOT=$T/links; NN_SELF=uninstall.sh\n{blk}"),
        "nn_unit_links x",
    );
    let t = host.dir.display();
    assert!(
        r.stdout.starts_with(&format!(
            "{t}/links/a.target.wants/x.service\n{t}/links/c.target.requires/x.service\n{t}/links/x-alias.service\nRESULT ok"
        )),
        "{r:#?}"
    );
    assert!(
        r.calls.iter().all(|c| c.starts_with("systemctl show -p ")),
        "{r:#?}"
    );
    for script in ["deploy/install.sh", "deploy/uninstall.sh"] {
        let text = read(script);
        assert!(
            !text
                .lines()
                .any(|l| !l.trim_start().starts_with('#') && l.contains("--dry-run")),
            "{script}: systemd's --dry-run is no dry run"
        );
    }
}

/// The fix round of #658 (item 7, adversarial #9/#10/#17): the staged copy
/// of the tree's agent is hashed after the copy and must have the digest
/// the tree's verified MANIFEST.sha256 gives; an agent that names no
/// version stops the run; the rollback never asks a window with an empty
/// key.
#[test]
fn the_staged_agent_is_verified_and_an_unknown_version_stops_the_run() {
    let dir = case_dir("stage-verified");
    fs::create_dir_all(dir.join("stage")).unwrap();
    fs::write(dir.join("agent"), "#!/bin/sh\necho northnarrow-agent 9\n").unwrap();
    let fns = [
        "exec_allowed_under",
        "stage_tree_agent",
        "unstage_tree_agent",
    ]
    .map(|f| shell_fn("deploy/install.sh", f))
    .join("\n");
    let run = |sha: &str| {
        Command::new("bash")
            .arg("-c")
            .arg(format!(
                "set -uo pipefail\nTREE_AGENT=\"\"\nTREE_AGENT_SHA={sha}\n{fns}\nstage_tree_agent || {{ echo refused; exit 0; }}\n\"$TREE_AGENT\""
            ))
            .env("STAGE_ROOT", dir.join("stage"))
            .env("AGENT_BIN", dir.join("agent"))
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap()
    };
    let good = {
        let o = Command::new("sha256sum")
            .arg(dir.join("agent"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout)
            .split(' ')
            .next()
            .unwrap()
            .to_string()
    };
    let o = run(&good);
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "northnarrow-agent 9\n",
        "{o:?}"
    );
    let o = run(&"0".repeat(64));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "refused\n", "{o:?}");
    assert!(
        String::from_utf8_lossy(&o.stderr)
            .contains("the staged copy of the tree's agent has sha256"),
        "{o:?}"
    );
    let left = fs::read_dir(dir.join("stage")).unwrap().count();
    assert_eq!(left, 0, "the refused copy is removed");
    // a killed run's stage directory, an hour old, goes; a fresh one stays
    for (name, age) in [
        ("nn-install-stage.old", "2 hours ago"),
        ("nn-install-stage.new", "now"),
    ] {
        fs::create_dir_all(dir.join("stage").join(name)).unwrap();
        let st = Command::new("touch")
            .arg("-d")
            .arg(age)
            .arg(dir.join("stage").join(name))
            .status()
            .unwrap();
        assert!(st.success());
    }
    let o = run(&good);
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "northnarrow-agent 9\n",
        "{o:?}"
    );
    assert!(!dir.join("stage/nn-install-stage.old").exists());
    assert!(dir.join("stage/nn-install-stage.new").exists());
    fs::remove_dir_all(dir.join("stage")).unwrap();
    fs::create_dir_all(dir.join("stage")).unwrap();
    // a release tree with no line for its agent: refused
    fs::write(dir.join("MANIFEST.sha256"), "").unwrap();
    let o = Command::new("bash")
        .arg("-c")
        .arg(format!("set -uo pipefail\nTREE_AGENT=\"\"\nTREE_AGENT_SHA=\"\"\nREPO_ROOT={}\n{fns}\nstage_tree_agent || echo refused", dir.display()))
        .env("STAGE_ROOT", dir.join("stage"))
        .env("AGENT_BIN", dir.join("agent"))
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout), "refused\n", "{o:?}");
    // the version: empty, or a failing agent, stops tree_version
    let tv = section("deploy/install.sh", "tree_version() {", "\n}\n");
    assert!(
        tv.contains("if (( rc != 0 )) || [[ -z $new_ver ]]; then"),
        "{tv}"
    );
    assert!(!tv.contains("new_ver=${new_ver:-unknown}"), "{tv}");
    assert!(!tv.contains("--version 2>/dev/null) || true"), "{tv}");
    // the rollback with no key: said, no window asked with an empty key
    let body = shell_fn("deploy/install.sh", "txn_new_window");
    let key_check = body
        .find("if [[ -z $GRANT_KEY ]]; then")
        .expect("the key checked");
    assert!(key_check < body.find("window-run --key").unwrap(), "{body}");
    assert!(
        key_check < body.find("open_trusted_installer_window").unwrap(),
        "{body}"
    );
}

/// The fix round of #658 (item 7, adversarial #7): on a real host (root) a
/// test harness setting in the environment is ignored, said; the layout
/// (BIN_DIR, …) is kept; the block is the same in both scripts and names
/// every setting of theirs that is not the layout's.
#[test]
fn test_harness_settings_are_never_honoured_on_a_real_host() {
    let blk = block("deploy/install.sh", "test_only_env");
    assert_eq!(blk, block("deploy/uninstall.sh", "test_only_env"));
    let list = |name: &str| -> Vec<String> {
        let at = blk.find(&format!("{name}=(")).unwrap() + name.len() + 2;
        blk[at..at + blk[at..].find(')').unwrap()]
            .split_whitespace()
            .map(str::to_string)
            .collect()
    };
    let (host, test) = (list("NN_HOST_ENV"), list("NN_TEST_ENV"));
    for script in ["deploy/install.sh", "deploy/uninstall.sh"] {
        let env = section(script, "NN_SCRIPT_ENV=(", ")");
        for v in env.trim_start_matches("NN_SCRIPT_ENV=(").split_whitespace() {
            assert!(
                host.contains(&v.to_string()) != test.contains(&v.to_string()),
                "{script}: {v} in exactly one list"
            );
        }
    }
    // run as root (EUID faked by the text): ignored, said; the layout kept
    let probe = |euid: &str| {
        Command::new("bash")
            .arg("-c")
            .arg(format!(
                "{}\necho \"PROC=${{PROC_ROOT:-unset}} BIN=${{BIN_DIR:-unset}} H=$NN_TEST_HARNESS\"",
                blk.replace("$EUID", euid)
            ))
            .env("PROC_ROOT", "/tmp/fake-proc")
            .env("BIN_DIR", "/usr/bin")
            .output()
            .unwrap()
    };
    let o = probe("0");
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "PROC=unset BIN=/usr/bin H=0\n",
        "{o:?}"
    );
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("ignoring PROC_ROOT from the environment"),
        "{o:?}"
    );
    let o = probe("1000");
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        "PROC=/tmp/fake-proc BIN=/usr/bin H=1\n",
        "{o:?}"
    );
    // a real host's run again keeps the layout only
    for script in ["deploy/install.sh", "deploy/uninstall.sh"] {
        assert!(
            read(script)
                .contains("(( ${NN_TEST_HARNESS:-1} )) || NN_SCRIPT_ENV=(\"${NN_HOST_ENV[@]}\")"),
            "{script}"
        );
    }
}

/// The fix round of #658 (item 7): the run again under window-run hands on
/// the agent it started for the window by that agent's main pid (what the
/// run again checks), and 0 when it started none.
#[test]
fn the_run_again_hands_on_the_started_agent_by_its_main_pid() {
    let host = Host::new("started-pid-handed", &["northnarrow-agent"], true, false);
    let blk = block("deploy/install.sh", "tree_window");
    for (started, want) in [
        ("1", "NN_STARTED_FOR_WINDOW=4242"),
        ("0", "NN_STARTED_FOR_WINDOW=0"),
    ] {
        let r = host.run(
            &format!(
                "NN_SELF=install.sh; NN_SCRIPT_PATH=$T/self.sh; NN_ARGS=(--upgrade); NN_SCRIPT_ENV=()\n{blk}\nSTARTED_FOR_WINDOW={started}"
            ),
            "nn_reexec /bin/echo",
        );
        assert!(r.stdout.contains(want), "{started}: {r:#?}");
    }
}

// ── Lot 2.4b: the upgrade's handover (upgrade_handover) ─────────────────

/// `bash -c` of the upgrade_handover block in `dir` (BIN_DIR, BPFFS_ROOT
/// and the state under it), with `prelude` (stub functions) before and
/// `cmd` after: (status, stdout, stderr).
fn handover_run(dir: &Path, prelude: &str, cmd: &str) -> (i32, String, String) {
    let script = format!(
        "set -uo pipefail\nNN_SELF=install.sh\nBIN_DIR=$1/bin\nBPFFS_ROOT=$1/bpf/northnarrow\n\
         RUN_DIR=$1/run\nROLLBACK_LOCK=$1/run/upgrade-rollback.lock\n\
         install() {{ cp -- \"${{@: -2:1}}\" \"${{@: -1}}\"; }}\n\
         T=$1\nAGENT_BIN=$1/tree/northnarrow-agent\nWATCHDOG_BIN=$1/tree/northnarrow-watchdog\n\
         nn_admin_knows() {{ [ ! -e \"$T/old-admin\" ]; }}\nrm_pin_root() {{ echo rm_pin_root >> \"$T/calls\"; rm -rf \"$BPFFS_ROOT\"; }}\n\
         {}\n{prelude}\n{}\nHANDOVER_STATE=$T/handover.state\n{cmd}\n",
        block("deploy/install.sh", "rollback_lock"),
        block("deploy/install.sh", "upgrade_handover")
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(dir)
        .output()
        .expect("bash runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Named test (lot 2.4b, the fix round of #662, F3): the pin root moved
/// aside, the next root the old agent made (kept by the old set, named in
/// its signed manifest) takes the name at once — no instant where the name
/// is free for a directory no set keeps; a name taken in between fails the
/// move (the rollback), never a planted root kept.
#[test]
fn the_old_agent_s_next_root_takes_the_name_at_once() {
    use std::os::unix::fs::MetadataExt;
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let dir = handover_case("handover-next-root", 0);
    fs::create_dir_all(dir.join("bpf/northnarrow/sub")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow-next")).unwrap();
    let next = ino(&dir.join("bpf/northnarrow-next"));
    let ok = "mountpoint() { return 1; }";
    let (_, out, err) = handover_run(&dir, ok, "handover_move_root; echo rc=$?");
    assert!(out.contains("rc=0"), "{out}{err}");
    assert!(
        dir.join("bpf/northnarrow-handover/sub").is_dir(),
        "the old set aside"
    );
    assert_eq!(
        ino(&dir.join("bpf/northnarrow")),
        next,
        "the next root took the name"
    );
    assert!(!dir.join("bpf/northnarrow-next").exists());
    // the name taken in between (a directory holding a map) at every try
    // (the fix round's lab: a racer that keeps making it): the move fails,
    // never a planted root kept under the name. The input changed with the
    // set-aside below (a racer that wins once no longer fails the move):
    // it now makes the directory again after each of the installer's
    // renames, so all its tries meet one.
    fs::remove_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow-next")).unwrap();
    let racer = "mountpoint() { return 1; }\nlogger() { :; }\n\
        mv() { command mv \"$@\" || return; [ \"$4\" = \"$BPFFS_ROOT\" ] || { mkdir -p \"$BPFFS_ROOT\" && : > \"$BPFFS_ROOT/PROTECTED_PIDS\"; }; return 0; }";
    let (_, out, err) = handover_run(&dir, racer, "handover_move_root; echo rc=$?");
    assert!(
        out.contains("rc=1") && err.contains("could not take the name"),
        "{out}{err}"
    );
    assert!(
        dir.join("bpf/northnarrow-next").is_dir(),
        "the next root kept"
    );
}

/// Named test (lot 2.4b, the fix round's lab: HPR on 6.8 and 5.14). A root
/// outside the window won the race for the canonical name between the two
/// renames (a directory with an entry in it): the next root's rename failed
/// (`Directory not empty`) and the upgrade rolled back. What it made is set
/// aside under a name of its own, kept with its entry (the census signs it),
/// never reused; the next root takes the name (by its inode), said. The
/// rollback of a stop whose root was moved aside gives the name back to the
/// next root the same way (`handover_root_back`), so that the restored
/// agent adopts its own set again; it never moves a root when there is no
/// handover directory.
#[test]
fn a_root_planted_during_the_move_is_set_aside_never_reused() {
    use std::os::unix::fs::MetadataExt;
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let dir = handover_case("handover-planted-root", 0);
    fs::create_dir_all(dir.join("bpf/northnarrow-next")).unwrap();
    let next = ino(&dir.join("bpf/northnarrow-next"));
    // wins once: right after the old root moved aside
    let once = "mountpoint() { return 1; }\nlogger() { :; }\n\
        mv() { command mv \"$@\" || return; if [ \"$4\" = \"$(handover_dir)\" ]; then mkdir -p \"$BPFFS_ROOT/planted\" && : > \"$BPFFS_ROOT/PROTECTED_PIDS\"; fi; return 0; }";
    let (_, out, err) = handover_run(&dir, once, "handover_move_root; echo rc=$?");
    assert!(out.contains("rc=0"), "{out}{err}");
    assert!(
        err.contains("made by another") && err.contains("never reused"),
        "{err}"
    );
    assert_eq!(
        ino(&dir.join("bpf/northnarrow")),
        next,
        "the next root has the name"
    );
    assert!(
        !dir.join("bpf/northnarrow/planted").exists(),
        "never reused"
    );
    let aside: Vec<PathBuf> = fs::read_dir(dir.join("bpf"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("northnarrow-planted-")
        })
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert!(
        aside[0].join("planted").is_dir() && aside[0].join("PROTECTED_PIDS").exists(),
        "kept whole"
    );
    assert!(
        dir.join("bpf/northnarrow-handover/sub").is_dir(),
        "the old set aside"
    );
    // a try that fails with the name still free (the racer's directory gone
    // again, a transient error): tried again, never given up early
    fs::remove_dir_all(dir.join("bpf/northnarrow")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow-next")).unwrap();
    let next = ino(&dir.join("bpf/northnarrow-next"));
    let flaky = "mountpoint() { return 1; }\nlogger() { :; }\n\
        mv() { if [ \"$4\" = \"$BPFFS_ROOT\" ] && [ ! -e \"$T/failed-once\" ]; then : > \"$T/failed-once\"; return 1; fi; command mv \"$@\"; }";
    let (_, out, err) = handover_run(&dir, flaky, "handover_next_takes_name; echo rc=$?");
    assert!(out.contains("rc=0"), "{out}{err}");
    assert_eq!(
        ino(&dir.join("bpf/northnarrow")),
        next,
        "taken at the second try"
    );
    // the rollback of the stop: the next root (still beside a planted name)
    // takes the name back, the old set stays where the manifest says
    fs::remove_dir_all(dir.join("bpf/northnarrow")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow/planted")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow-next")).unwrap();
    let next = ino(&dir.join("bpf/northnarrow-next"));
    let (_, out, err) = handover_run(
        &dir,
        "mountpoint() { return 1; }",
        "handover_root_back; echo rc=$?",
    );
    assert!(
        out.contains("rc=0") && out.contains("adopts its own set"),
        "{out}{err}"
    );
    assert_eq!(ino(&dir.join("bpf/northnarrow")), next);
    assert!(dir.join("bpf/northnarrow-handover/sub").is_dir());
    // no handover directory: nothing moved
    fs::remove_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow-next")).unwrap();
    let root = ino(&dir.join("bpf/northnarrow"));
    let (_, out, err) = handover_run(
        &dir,
        "mountpoint() { return 1; }",
        "handover_root_back; echo rc=$?",
    );
    assert!(out.contains("rc=0"), "{out}{err}");
    assert_eq!(ino(&dir.join("bpf/northnarrow")), root);
    assert!(dir.join("bpf/northnarrow-next").is_dir());
    // the stop's rollback asks for it, with a handover only, before the files
    let rb = shell_fn("deploy/install.sh", "txn_rollback");
    let stop = &rb[rb.find("        stop)").expect("a stop case")..];
    let stop = &stop[..stop.find(";;").unwrap()];
    assert!(
        stop.contains(
            "if (( ${HANDOVER:-0} )); then handover_root_back || true; (( ${PKG_HANDOVER:-0} )) || handover_forget; fi"
        ),
        "{stop}"
    );
    assert!(rb.find("        stop)").unwrap() < rb.find("txn_restore ||").unwrap());
}

/// Named test (lot 2.4b, lab round r3: ROLLBACK INCOMPLETE): a new agent
/// that said `kept` exits on its own a moment later (exit 78, its own pins
/// dropped). The rollback waits for that exit — the unit `activating`,
/// then `active`, then `failed` — and takes the handover's path: the unit's
/// failure reset (`systemctl --failed` empty), its root gone, the old set
/// adopted again by the restored agent; never the window of an agent that
/// is going (`txn_take_down_new`: its socket refused). The state read
/// alone, an agent that never exits still takes its own window's path.
#[test]
fn a_refused_handover_s_rollback_waits_for_the_new_agent_s_exit() {
    let dir = handover_case("handover-kept-exit", 0);
    fs::create_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow")).unwrap();
    fs::write(dir.join("bpf/northnarrow/link_x"), "").unwrap();
    fs::write(dir.join("handover.state"), "signed kept 7 no proof\n").unwrap();
    // `is-active`: activating, active, active, then failed (exit 3)
    let going = "HANDOVER_EXIT_WAIT=5\n\
        systemctl() { case \"$1\" in is-active) n=$(cat \"$T/n\" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > \"$T/n\"; \
        case $n in 1) w=activating ;; 2|3) w=active ;; *) w=failed ;; esac; \
        [ \"$2\" = --quiet ] || echo $w; [ $w = failed ] && return 3; return 0 ;; \
        *) echo \"systemctl $*\" >> \"$T/calls\" ;; esac; }";
    let (_, out, err) = handover_run(&dir, going, "handover_take_down; echo rc=$?");
    assert!(
        out.contains("rc=0") && out.contains("adopts it again"),
        "{out}{err}"
    );
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(
        calls.contains("systemctl reset-failed northnarrow-agent.service"),
        "{calls}"
    );
    // fix round of #662 (F3): emptied, the directory kept
    assert!(!calls.contains("rm_pin_root"), "{calls}");
    assert!(dir.join("bpf/northnarrow").is_dir(), "the root kept");
    assert_eq!(
        fs::read_dir(dir.join("bpf/northnarrow")).unwrap().count(),
        0,
        "emptied (its link_x gone)"
    );
    assert!(
        fs::read_to_string(dir.join("n"))
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap()
            >= 4
    );
    // the wait in handover_start_agent's `kept` too, before its failure
    let start = block("deploy/install.sh", "upgrade_handover");
    let sa = &start[start.find("handover_start_agent() {").unwrap()..];
    let kept = &sa[sa.find("kept\\ *)").unwrap()..];
    let kept = &kept[..kept.find(";;").unwrap()];
    assert!(kept.contains("handover_wait_exit"), "{kept}");
    // an agent that never exits: its own window's path (rc 1), said
    let dir = handover_case("handover-kept-stuck", 0);
    fs::create_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    fs::write(dir.join("handover.state"), "signed kept 7 no proof\n").unwrap();
    let stuck = "HANDOVER_EXIT_WAIT=1\nsystemctl() { [ \"$1\" = is-active ] && { [ \"$2\" = --quiet ] || echo active; return 0; }; }";
    let (_, out, err) = handover_run(&dir, stuck, "handover_take_down; echo rc=$?");
    assert!(out.contains("rc=1"), "{out}{err}");
    assert!(err.contains("did not exit within 1s"), "{err}");
}

/// A case for the handover: the installed role binaries, the tree's, a
/// stub nn-admin answering `rc` (and its words).
fn handover_case(name: &str, admin_rc: i32) -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    let dir = case_dir(name);
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("tree")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow/sub")).unwrap();
    fs::write(dir.join("bpf/northnarrow/link_task_kill"), "old set").unwrap();
    for r in ["northnarrow-agent", "northnarrow-watchdog"] {
        fs::write(dir.join("bin").join(r), format!("old {r}")).unwrap();
        fs::write(dir.join("tree").join(r), format!("new {r}")).unwrap();
    }
    write_exec(
        &dir.join("bin/nn-admin"),
        &format!(
            // the fix round of #662 (F4): `handover-state` stands for the
            // real verb's check — a state line `signed <word>` is one whose
            // signature, window and boot verified; anything else `unknown`
            "if [ \"$1\" = handover-state ]; then l=$(head -n 1 -- \"$3\" 2>/dev/null); \
             case $l in 'signed '*) echo \"${{l#signed }}\"; exit 0;; esac; \
             echo \"unknown the state's signature is not the agent key's\"; exit 3; fi\n\
             echo \"nn-admin $*\" >> \"{}/calls\"\n[ {admin_rc} = 0 ] || echo 'refused: no MANIFEST.sha256 in the tree' >&2\nexit {admin_rc}",
            dir.display()
        ),
    );
    assert!(
        fs::metadata(dir.join("bin/northnarrow-agent"))
            .unwrap()
            .ino()
            > 0
    );
    dir
}

/// Named test (lot 2.4b, B5): the successors are named to the running
/// agent BEFORE its stop — the role binaries staged beside the installed
/// ones, the installed ones kept by their own inodes (`.nn-prev`, the ones
/// the old set knows, for a rollback). A refusal (an agent that does not
/// know the request, no MANIFEST.sha256, an unresolved inode generation:
/// signed by the agent) is said and leaves the purge path, nothing kept;
/// a handover directory already there (planted, or an earlier upgrade's)
/// is never reused.
#[test]
fn an_upgrade_names_its_successors_before_the_stop_or_takes_the_purge_path() {
    use std::os::unix::fs::MetadataExt;
    let prepare = "handover_prepare; echo \"rc=$? HANDOVER=$HANDOVER\"";
    let ok = handover_case("handover-named", 0);
    fs::write(ok.join("handover.state"), "released 1\n").unwrap();
    let (st, out, err) = handover_run(&ok, "", prepare);
    assert_eq!(st, 0, "{out}{err}");
    assert!(out.contains("rc=0 HANDOVER=1"), "{out}{err}");
    let calls = fs::read_to_string(ok.join("calls")).unwrap();
    assert!(
        calls.contains(&format!(
            "window-successor --agent {0}/bin/northnarrow-agent.nn-new --watchdog {0}/bin/northnarrow-watchdog.nn-new",
            ok.display()
        )),
        "{calls}"
    );
    for r in ["northnarrow-agent", "northnarrow-watchdog"] {
        let inst = fs::metadata(ok.join("bin").join(r)).unwrap();
        let prev = fs::metadata(ok.join("bin").join(format!(".{r}.nn-prev"))).unwrap();
        assert_eq!(
            (inst.dev(), inst.ino()),
            (prev.dev(), prev.ino()),
            "{r} kept by its inode"
        );
        assert_eq!(
            fs::read_to_string(ok.join("bin").join(format!("{r}.nn-new"))).unwrap(),
            format!("new {r}")
        );
    }
    assert!(
        !ok.join("handover.state").exists(),
        "a stale state is not read"
    );

    let refused = handover_case("handover-refused", 1);
    let (st, out, err) = handover_run(&refused, "", prepare);
    assert_eq!(st, 0, "{out}{err}");
    assert!(out.contains("rc=0 HANDOVER=0"), "{out}{err}");
    assert!(
        err.contains("no MANIFEST.sha256") && err.contains("the purge path"),
        "{err}"
    );
    for r in ["northnarrow-agent", "northnarrow-watchdog"] {
        assert!(!refused.join("bin").join(format!(".{r}.nn-prev")).exists());
        assert!(!refused.join("bin").join(format!("{r}.nn-new")).exists());
    }

    // an nn-admin of a release before the handover: not asked
    let older = handover_case("handover-older", 0);
    fs::write(older.join("old-admin"), "").unwrap();
    let (_, out, err) = handover_run(&older, "", prepare);
    assert!(
        out.contains("HANDOVER=0") && err.contains("does not know window-successor"),
        "{out}{err}"
    );
    assert!(!older.join("calls").exists());

    let planted = handover_case("handover-planted", 0);
    fs::create_dir_all(planted.join("bpf/northnarrow-handover")).unwrap();
    let (_, out, err) = handover_run(&planted, "", prepare);
    assert!(out.contains("HANDOVER=0"), "{out}{err}");
    assert!(err.contains("already exists"), "{err}");
    assert!(!planted.join("calls").exists(), "the agent is not asked");
}

/// Named test (lot 2.4b, B5): after the controlled stop the pin root is
/// moved aside, never removed — its lock unmounted first, every pin there
/// still (its links attached); a lock that stays is a failure, the root
/// untouched.
#[test]
fn the_pin_root_is_moved_aside_never_removed() {
    let dir = handover_case("handover-moved", 0);
    let mounted = "LOCKS=1\nmountpoint() { [ -e \"$1/../locked\" ] && return 0; (( LOCKS-- > 0 )); }\n\
                   umount() { echo \"umount $*\" >> \"$BPFFS_ROOT/../../calls\"; }";
    let (st, out, err) = handover_run(&dir, mounted, "handover_move_root");
    assert_eq!(st, 0, "{out}{err}");
    let root = dir.join("bpf/northnarrow");
    let moved = dir.join("bpf/northnarrow-handover");
    assert!(!root.exists());
    assert_eq!(
        fs::read_to_string(moved.join("link_task_kill")).unwrap(),
        "old set"
    );
    assert!(moved.join("sub").is_dir());
    assert!(
        fs::read_to_string(dir.join("calls"))
            .unwrap()
            .contains("umount -- ")
    );

    let stuck = handover_case("handover-stuck-lock", 0);
    fs::write(stuck.join("bpf/locked"), "").unwrap();
    let locked = "mountpoint() { return 0; }\numount() { return 1; }";
    let (st, _, err) = handover_run(&stuck, locked, "handover_move_root");
    assert_ne!(st, 0);
    assert!(err.contains("could not be unmounted"), "{err}");
    assert!(stuck.join("bpf/northnarrow/link_task_kill").exists());
}

/// Named test (lot 2.4b, B5): the new agent starts alone beside the old
/// set and the upgrade goes on only on its word `released`; `kept` (its
/// reason), a stop before its word, or no word in time fail the start —
/// the rollback — with the reason said.
#[test]
fn the_upgrade_goes_on_only_once_the_new_agent_released_the_old_set() {
    let dir = handover_case("handover-wait", 0);
    let sys = |active: &str| {
        format!(
            "systemctl() {{ case $1 in start) echo start >> \"$BPFFS_ROOT/../../calls\";; \
             is-active) [ \"${{2:-}}\" = --quiet ] && {{ [ {active} = active ]; return; }}; echo {active};; esac; }}\n\
             sleep() {{ :; }}"
        )
    };
    let run = |state: Option<&str>, active: &str, wait: u32| {
        match state {
            Some(s) => fs::write(dir.join("handover.state"), s).unwrap(),
            None => {
                let _ = fs::remove_file(dir.join("handover.state"));
            }
        }
        handover_run(
            &dir,
            &sys(active),
            &format!(
                "HANDOVER_WAIT={wait}\nhandover_start_agent; echo \"rc=$? why=$HANDOVER_FAILURE\""
            ),
        )
    };
    let (_, out, _) = run(Some("signed released 5\n"), "active", 2);
    assert!(
        out.contains("rc=0") && out.contains("released the old set"),
        "{out}"
    );
    let (_, out, _) = run(
        Some("signed kept 5 the self-test: inconclusive\n"),
        "failed",
        2,
    );
    assert!(
        out.contains("rc=1") && out.contains("inconclusive"),
        "{out}"
    );
    // its word read at once while it still runs (not after the wait)
    let (_, out, _) = run(
        Some("signed kept 5 the self-test: inconclusive\n"),
        "active",
        2,
    );
    assert!(
        out.contains("rc=1") && out.contains("kept the old set enforcing: 5 the self-test"),
        "{out}"
    );
    // its word written as it exits, read once more after the exit
    let _ = fs::remove_file(dir.join("handover.state"));
    fs::write(dir.join("handover.state"), "signed attached 5\n").unwrap();
    let (_, out, _) = handover_run(
        &dir,
        "systemctl() { case $1 in is-active) [ \"${2:-}\" = --quiet ] && return 1; \
         echo 'signed kept 5 no proof: timeout' > \"$HANDOVER_STATE\"; echo failed;; esac; }\nsleep() { :; }",
        "HANDOVER_WAIT=2\nhandover_start_agent; echo \"rc=$? why=$HANDOVER_FAILURE\"",
    );
    assert!(
        out.contains("rc=1")
            && out.contains("kept the old set enforcing: 5 no proof: timeout")
            && !out.contains("stopped before"),
        "{out}"
    );
    let (_, out, _) = run(None, "failed", 2);
    assert!(
        out.contains("rc=1") && out.contains("stopped before its handover"),
        "{out}"
    );
    let (_, out, _) = run(Some("signed attached 5\n"), "active", 1);
    assert!(
        out.contains("rc=1") && out.contains("no handover within 1s"),
        "{out}"
    );
    // a crash after its attach: started once more (it re-adopts), never twice
    let _ = fs::remove_file(dir.join("calls"));
    let (_, out, _) = run(Some("signed releasing 5\n"), "failed", 2);
    assert!(
        out.contains("rc=1") && out.contains("started again, it adopts the old set again"),
        "{out}"
    );
    let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
    assert_eq!(calls.matches("start").count(), 2, "{calls}");
    let (_, out, _) = run(Some("signed attached 5\n"), "activating", 1);
    assert!(
        out.contains("rc=1") && out.contains("no handover within"),
        "{out}"
    );
}

/// Named test (lot 2.4b, the fix round of #662, F4): the handover's state
/// file is writable by any root outside the window; the installer reads it
/// only through `nn-admin handover-state` (the agent's signature, this
/// window, this boot). A forged raw word — `alone` (which removed the old
/// set before the new one attached), `released` (a commit the new agent
/// could still refuse), `kept` (a forced rollback), `attached` — is
/// `unknown`: said, never acted on, the old set kept until the time runs
/// out. No signed word but the old set released (only the new agent's
/// release removes it) and the new agent running: the upgrade goes on.
#[test]
fn a_forged_handover_state_never_removes_the_old_set() {
    let dir = handover_case("handover-forged", 0);
    let old = dir.join("bpf/northnarrow-handover");
    let active = "systemctl() { case $1 in is-active) [ \"${2:-}\" = --quiet ] && return 0; echo active;; esac; }\nsleep() { :; }";
    for forged in [
        "alone 0 forged\n",
        "released 5\n",
        "kept 5 forged\n",
        "attached 5\n",
    ] {
        fs::create_dir_all(old.join("sub")).unwrap();
        fs::write(old.join("sub/link_task_kill"), "old set").unwrap();
        fs::write(dir.join("handover.state"), forged).unwrap();
        let (_, out, err) = handover_run(
            &dir,
            active,
            "HANDOVER_WAIT=1\nhandover_start_agent; echo \"rc=$? why=$HANDOVER_FAILURE\"",
        );
        assert!(
            out.contains("rc=1") && out.contains("no handover within 1s"),
            "{forged:?}: {out}{err}"
        );
        assert!(
            old.join("sub/link_task_kill").exists(),
            "{forged:?}: the old set removed: {out}{err}"
        );
        assert!(
            err.contains("not the new agent's signed word"),
            "{forged:?}: {err}"
        );
        // the rollback's read of it: a refusal never assumed, its exit
        // waited for, the old set kept
        let stuck = "HANDOVER_EXIT_WAIT=1\nsystemctl() { [ \"$1\" = is-active ] && { [ \"$2\" = --quiet ] || echo active; return 0; }; }";
        let (_, out, err) = handover_run(&dir, stuck, "handover_take_down; echo rc=$?");
        assert!(out.contains("rc=1"), "{forged:?}: {out}{err}");
        assert!(old.join("sub/link_task_kill").exists(), "{forged:?}");
    }
    // a word not verified may be a refusal: the rollback waits for the new
    // agent's exit (activating, active, then failed) and takes the
    // handover's path, never the window of an agent that is going
    fs::write(dir.join("handover.state"), "kept 5 forged\n").unwrap();
    let _ = fs::remove_file(dir.join("n"));
    let going = "HANDOVER_EXIT_WAIT=5\n\
        systemctl() { case \"$1\" in is-active) n=$(cat \"$T/n\" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > \"$T/n\"; \
        case $n in 1) w=activating ;; 2|3) w=active ;; *) w=failed ;; esac; \
        [ \"$2\" = --quiet ] || echo $w; [ $w = failed ] && return 3; return 0 ;; \
        *) echo \"systemctl $*\" >> \"$T/calls\" ;; esac; }";
    let (_, out, err) = handover_run(&dir, going, "handover_take_down; echo rc=$?");
    assert!(
        out.contains("rc=0") && out.contains("adopts it again"),
        "{out}{err}"
    );
    // the old set released by the new agent, its word hidden: goes on
    fs::remove_dir_all(&old).unwrap();
    let _ = fs::remove_file(dir.join("handover.state"));
    let (_, out, err) = handover_run(
        &dir,
        active,
        "HANDOVER_WAIT=1\nhandover_start_agent; echo \"rc=$? why=$HANDOVER_FAILURE\"",
    );
    assert!(
        out.contains("rc=0") && err.contains("the old set is released and the new agent runs"),
        "{out}{err}"
    );
}

/// Named test (lot 2.4b, the coordinator's rule "a leftover never blocks
/// protection"): a new agent that did not take the old set (`alone`: its
/// manifest did not verify) enforces on its own set — the upgrade goes on
/// and the leftover handover directory goes inside the window; one its
/// own hooks keep is said, never a failure. The purge path drops an
/// earlier upgrade's leftover before the root, and the uninstall removes
/// it with the tracker's directories.
#[test]
fn a_leftover_handover_directory_never_blocks_the_upgrade_and_goes_with_the_purge() {
    let dir = handover_case("handover-leftover", 0);
    let leftover = dir.join("bpf/northnarrow-handover");
    let plant = || {
        fs::create_dir_all(leftover.join("sub")).unwrap();
        fs::write(leftover.join("sub/link_planted"), "").unwrap();
    };
    plant();
    fs::write(
        dir.join("handover.state"),
        "signed alone 0 its manifest: a bad signature\n",
    )
    .unwrap();
    let active = "systemctl() { case $1 in is-active) [ \"${2:-}\" = --quiet ] && return 0; echo active;; esac; }\nsleep() { :; }";
    let (_, out, err) = handover_run(
        &dir,
        active,
        "HANDOVER_WAIT=2\nhandover_start_agent; echo \"rc=$? why=$HANDOVER_FAILURE\"",
    );
    assert!(
        out.contains("rc=0 why=\n") || out.ends_with("rc=0 why="),
        "{out}{err}"
    );
    assert!(out.contains("enforces alone on its own set"), "{out}");
    assert!(out.contains("leftover"), "{out}");
    assert!(!leftover.exists(), "the leftover goes: {out}{err}");
    // its last word after its exit counts too
    plant();
    let gone = "systemctl() { case $1 in is-active) [ \"${2:-}\" = --quiet ] && return 3; echo failed;; esac; }\nsleep() { :; }";
    let (_, out, _) = handover_run(
        &dir,
        gone,
        "HANDOVER_WAIT=2\nhandover_start_agent; echo \"rc=$?\"",
    );
    assert!(out.contains("rc=0") && !leftover.exists(), "{out}");
    // one its own hooks keep: said, rc 0 (a read-only directory stands in)
    plant();
    let (_, out, err) = handover_run(
        &dir,
        "rm() { return 1; }",
        "handover_drop_leftover; echo \"rc=$?\"",
    );
    assert!(out.contains("rc=0"), "{out}{err}");
    assert!(err.contains("goes at the next reboot"), "{err}");
    assert!(leftover.exists());
    // the purge path: the leftover dropped before the root is purged
    let s = read("deploy/install.sh");
    let purge = s
        .find("        purge_pin_root || { TXN_REASON=\"the pin root could not be removed\"; exit 1; }")
        .expect("the purge path");
    let dropped = s[..purge]
        .rfind("        handover_drop_leftover\n")
        .expect("dropped");
    assert!(purge - dropped < 120, "right before the purge");
    // the uninstall: with the tracker's directories, before the root
    let fns = [
        "tracker_pin_dirs",
        "pins_present",
        "rm_pin_root",
        "remove_pins",
    ]
    .map(|f| shell_fn("deploy/uninstall.sh", f))
    .join("\n");
    let script = format!(
        "set -uo pipefail\nBPFFS_ROOT=$1/bpf/northnarrow\n{fns}\ntracker_pin_dirs\nremove_pins\npins_present || echo gone"
    );
    let o = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains(&leftover.display().to_string()), "{out}");
    assert!(out.contains("gone"), "{out}");
    assert!(!leftover.exists() && !dir.join("bpf/northnarrow").exists());
}

/// Named test (lot 2.4b, B5): a handover the new agent did not complete
/// rolls back with the old set: the role binaries come back by their own
/// inodes (the ones the old set knows — a copy would be a stranger to
/// it), the new agent's empty root goes, and the new agent is not started
/// again; one still running is left to its own window (non-zero). The
/// commit drops the kept inodes.
#[test]
fn a_failed_handover_restores_the_role_binaries_by_their_own_inodes() {
    use std::os::unix::fs::MetadataExt;
    let dir = handover_case("handover-rollback", 0);
    let bin = dir.join("bin");
    let prepare = "handover_prepare";
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let old = ino(&bin.join("northnarrow-agent"));
    let (st, out, err) = handover_run(
        &dir,
        "",
        &format!(
            "{prepare}\nmv -fT \"$BIN_DIR/northnarrow-agent.nn-new\" \"$BIN_DIR/northnarrow-agent\"\n\
             handover_restore_role \"$BIN_DIR/northnarrow-agent\"; echo a=$?\n\
             handover_restore_role \"$BIN_DIR/northnarrow-watchdog\"; echo w=$?\n\
             handover_restore_role \"$BIN_DIR/nn-admin\"; echo n=$?"
        ),
    );
    assert_eq!(st, 0, "{out}{err}");
    assert!(
        out.contains("a=0") && out.contains("w=0") && out.contains("n=1"),
        "{out}"
    );
    assert_eq!(
        ino(&bin.join("northnarrow-agent")),
        old,
        "the old inode is back"
    );
    assert_eq!(
        fs::read_to_string(bin.join("northnarrow-agent")).unwrap(),
        "old northnarrow-agent"
    );
    assert!(!bin.join(".northnarrow-agent.nn-prev").exists());
    assert!(
        !bin.join(".northnarrow-watchdog.nn-prev").exists(),
        "not switched: dropped"
    );

    // the take-down: the new agent stopped, the old set aside, its root
    // (the one the old agent made) holding its pins
    fs::create_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow/sub")).unwrap();
    fs::write(dir.join("bpf/northnarrow/sub/link_x"), "").unwrap();
    let stopped = "systemctl() { [ \"$1\" = is-active ] && return 3; echo \"systemctl $*\" >> \"$BPFFS_ROOT/../../calls\"; }";
    let (_, out, err) = handover_run(&dir, stopped, "handover_take_down; echo rc=$?");
    assert!(
        out.contains("rc=0") && out.contains("adopts it again"),
        "{out}{err}"
    );
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    // fix round of #662 (F3): the root emptied, its directory kept — the
    // one the old agent made (the restored agent pins only there)
    assert!(!calls.contains("rm_pin_root"), "{calls}");
    assert!(dir.join("bpf/northnarrow").is_dir(), "the root kept");
    assert_eq!(
        fs::read_dir(dir.join("bpf/northnarrow")).unwrap().count(),
        0,
        "emptied"
    );
    assert!(!calls.contains("systemctl start"), "{calls}");
    let running = "systemctl() { [ \"$1\" = is-active ] && return 0; }";
    let (_, out, _) = handover_run(&dir, running, "handover_take_down; echo rc=$?");
    assert!(out.contains("rc=1"), "{out}");

    // the commit
    let done = handover_case("handover-commit", 0);
    let (_, out, err) = handover_run(&done, "", &format!("{prepare}\nhandover_commit"));
    for r in ["northnarrow-agent", "northnarrow-watchdog"] {
        assert!(
            !done.join("bin").join(format!(".{r}.nn-prev")).exists(),
            "{out}{err}"
        );
    }
}

/// Named test (lot 2.4c): the package flow's handover in its order. The
/// pre-unpack hook (`--package-prepare`) keeps a running agent that takes
/// successors running: the files backed up and the role binaries kept by
/// their inodes before the state is written, the window left open for the
/// unpack, and nothing stopped (the hook exits before the stop phase). The
/// configure step names the INSTALLED files, then asks the controlled stop,
/// arms the rollback only once that stop completed, moves the pin root
/// aside (or, with no successors, purges it), and checks the health
/// itself, committing or rolling back (the rolled-back record written).
/// The hooks call those steps: preinst `--package-prepare` for an upgrade
/// only, the rpm %post names its package, the deb abort drops a prepared
/// handover, the rpm %posttrans refuses a rolled-back transaction.
#[test]
fn the_package_upgrade_runs_the_handover_s_steps_in_order() {
    let blk = block("deploy/install.sh", "package_handover");
    let at = |what: &str| blk.find(what).unwrap_or_else(|| panic!("no `{what}`"));
    let prep = &blk[at("pkg_handover_prepare() {")..at("pkg_handover_load() {")];
    let p = |what: &str| prep.find(what).unwrap_or_else(|| panic!("no `{what}`"));
    assert!(
        p("txn_backup") < p("ln -f --") && p("ln -f --") < p("> \"$PKG_HANDOVER_FILE.nn-new\"")
    );
    assert!(p("NN_PKG_WINDOW=0") > p("mv -fT -- \"$PKG_HANDOVER_FILE.nn-new\""));
    assert!(
        !prep.contains("stop_nn_units"),
        "the pre-unpack hook never stops the agent"
    );
    let stop = &blk[at("pkg_handover_stop() {")..at("pkg_handover_done() {")];
    let q = |what: &str| stop.find(what).unwrap_or_else(|| panic!("no `{what}`"));
    assert!(stop.contains("window-successor --agent \"$BIN_DIR/northnarrow-agent\" \\\n                --watchdog \"$BIN_DIR/northnarrow-watchdog\""));
    assert!(q("window-successor") < q("if ! stop_nn_units; then"));
    assert!(q("if ! stop_nn_units; then") < q("trap txn_on_exit EXIT"));
    assert!(q("trap txn_on_exit EXIT") < q("handover_move_root ||"));
    assert!(q("handover_move_root ||") < q("purge_pin_root ||"));
    assert!(
        q("open_trusted_installer_window") < q("NN_PKG_WINDOW=0")
            && q("NN_PKG_WINDOW=0") < q("window-successor")
    );
    let install = read("deploy/install.sh");
    let main = &install[install.find("# <<< package_handover").unwrap()..];
    let m = |what: &str| main.find(what).unwrap_or_else(|| panic!("no `{what}`"));
    assert!(
        m("pkg_handover_load; then\n        pkg_handover_stop")
            < m("nn_admin_knows window-successor && pkg_handover_prepare; then\n        exit 0")
    );
    assert!(
        m("nn_admin_knows window-successor && pkg_handover_prepare") < m("    TXN_PHASE=stop\n")
    );
    let fin = &main[m("if [[ $MODE == configure ]] && (( PKG_HANDOVER )); then")..];
    let f = |what: &str| fin.find(what).unwrap_or_else(|| panic!("no `{what}`"));
    assert!(
        f("upgrade_health_check") < f("txn_commit") && f("txn_commit") < f("pkg_handover_done")
    );
    assert!(f("pkg_handover_done") < f("if [[ $MODE == configure ]]; then"));
    let rb = section("deploy/install.sh", "txn_rollback() {", "\n}\n");
    assert!(rb.contains(
        "if (( ${PKG_HANDOVER:-0} )); then pkg_handover_rolled_back \"$stage\" \"$reason\"; fi"
    ));
    let pre = read("deploy/release/pkg/preinst.sh");
    assert!(
        pre.contains(
            "    upgrade|[2-9]|[1-9][0-9]*) [ \"$bindir\" = /usr/bin ] && step=--package-prepare ;;"
        ),
        "{pre}"
    );
    assert!(pre.contains("bash -p \"$script\" \"$step\""), "{pre}");
    assert!(read("deploy/release/pkg/prerm.sh").contains("--package-stop"));
    assert!(!read("deploy/release/pkg/prerm.sh").contains("--package-prepare"));
    let post = read("deploy/release/pkg/postinst.sh");
    assert!(
        post.contains("RPM_PACKAGE_NAME=northnarrow BIN_DIR=/usr/bin"),
        "{post}"
    );
    let postrm = read("deploy/release/pkg/postrm.sh");
    assert!(
        postrm.contains("        drop_prepared || true\n        restart_stopped || exit 1"),
        "{postrm}"
    );
    let pt = read("deploy/release/pkg/posttrans.sh");
    assert!(
        pt.find("package-rolled-back").unwrap() < pt.rfind("--package-verify").unwrap(),
        "{pt}"
    );
    let mk = read("deploy/release/mk-packages.sh");
    assert!(
        mk.contains("> \"$root/usr/share/northnarrow/MANIFEST.sha256\""),
        "packages ship the payload's digests"
    );
    // the coordinator's strict delegation: the configure hook and its
    // install.sh are listed by the names the agent holds them to
    let succ = read("crates/nn-linux/src/anti_tamper/successor.rs");
    assert!(
        succ.contains("pub const CONFIGURE_HOOKS: [&str; 2] = [\"deb-postinst\", \"rpm-post\"];")
    );
    assert!(succ.contains("pub const PACKAGE_SCRIPT: &str = \"install.sh\";"));
    assert!(
        mk.contains("printf '%s  ./scriptlets/deb-postinst\\n%s  ./scriptlets/rpm-post\\n'"),
        "{mk}"
    );
    assert!(
        mk.contains("usr/share/northnarrow/deploy/install.sh -type f"),
        "{mk}"
    );
    assert!(
        mk.contains("got=$(rpm -qp --qf '%{POSTIN}' \"$pkg\" | sha256sum)"),
        "the rpm's %post checked"
    );
    assert!(
        mk.find("render \"deploy/release/pkg/$s.sh\"").unwrap() < mk.find("deb_hook_sha=").unwrap()
    );
}

/// Named test (lot 2.4b, B5): the handover's steps in the upgrade, in
/// their order — the successors named before the stop phase, the root
/// moved aside (never purged) after the controlled stop, the role
/// binaries not staged again at the switch, the new agent started alone
/// and waited for before the units, the rollback's take-down, the restore
/// by inode, and the commit. Removing any step fails here.
#[test]
fn the_upgrade_runs_the_handover_s_steps_in_order() {
    let s = read("deploy/install.sh");
    let at = |what: &str| s.find(what).unwrap_or_else(|| panic!("no `{what}`"));
    // the script's main flow, after the package_handover block (lot 2.4c:
    // the package flow's own steps are checked by
    // the_package_upgrade_runs_the_handover_s_steps_in_order)
    let main = at("# <<< package_handover");
    let at_main = |what: &str| {
        main + s[main..]
            .find(what)
            .unwrap_or_else(|| panic!("no `{what}` in the main flow"))
    };
    let prepare = at_main("        handover_prepare || exit 1\n");
    let stop_phase = at_main("    TXN_PHASE=stop\n");
    let stop = at_main(
        "stop_nn_units || { TXN_REASON=\"the agent refused its controlled stop\"; exit 1; }",
    );
    let moved = at_main("handover_move_root || { TXN_REASON=");
    let purge = at_main(
        "        purge_pin_root || { TXN_REASON=\"the pin root could not be removed\"; exit 1; }",
    );
    assert!(prepare < stop_phase && stop_phase < stop && stop < moved && moved < purge);
    assert!(s[stop..purge].contains("if (( HANDOVER )); then"));
    let switch = at("TXN_PHASE=switch");
    let staged = &s[switch..at("echo \"install.sh: switching binaries and units (rename)\"")];
    assert!(staged.contains(
        "if (( ! HANDOVER )); then\n    install -m 755 -o root -g root \"$AGENT_BIN\"    \"$BIN_DIR/northnarrow-agent.nn-new\""
    ));
    let start = at("    TXN_PHASE=start\n");
    let waited = at("if (( HANDOVER )) && ! handover_start_agent; then");
    let units = at("    start_units \"${UNITS_TO_RESTART[@]}\"\n    if [[ $MODE == configure ]]");
    assert!(start < waited && waited < units);
    let rollback = &s[at("txn_rollback() {")..];
    // the call itself, not a comment naming it (mutant: the call gone)
    assert!(
        rollback
            .find("if (( ${HANDOVER:-0} )) && handover_take_down; then")
            .unwrap()
            < rollback.find("txn_take_down_new").unwrap()
    );
    let restore = &s[at("txn_restore() {")..];
    let restore = &restore[..restore.find("\n}\n").unwrap()];
    assert!(
        restore.find("handover_restore_role \"$p\"").unwrap()
            < restore
                .find("\"$TXN_DIR/backup$p\" \"$p.nn-rollback\"")
                .unwrap()
    );
    let commit = &s[at("txn_commit() {")..];
    assert!(commit[..commit.find("\n}\n").unwrap()].contains("handover_commit"));
}

/// Named test (lot 2.4b, lab round 1 on ubuntu2204/2404: every upgrade took
/// the purge path, "the requester … is not asked by the window's script
/// (its parent … is not the window-run root's script)"): the agent takes
/// the successors only from the window root's script itself — the
/// requester's parent — so `nn-admin window-successor` runs in the
/// script's own shell, never inside a command substitution (a subshell:
/// another parent). The stub records its parent; the block's shell has an
/// EXIT trap like install.sh's.
#[test]
fn the_successors_are_asked_by_the_script_s_own_shell_never_a_subshell() {
    let dir = handover_case("handover-parent", 0);
    write_exec(
        &dir.join("bin/nn-admin"),
        &format!(
            "echo \"parent=$PPID\" >> \"{}/calls\"\necho 'taken'\nexit 0",
            dir.display()
        ),
    );
    let (st, out, err) = handover_run(
        &dir,
        "trap ':' EXIT",
        "handover_prepare; echo \"rc=$? HANDOVER=$HANDOVER main=$$\"",
    );
    assert_eq!(st, 0, "{out}{err}");
    assert!(out.contains("rc=0 HANDOVER=1"), "{out}{err}");
    let main = out
        .split("main=")
        .nth(1)
        .and_then(|m| m.split_whitespace().next())
        .expect("the shell's pid")
        .to_string();
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(
        calls.contains(&format!("parent={main}\n")),
        "window-successor's parent is not the script's shell {main}: {calls}"
    );
    // and nowhere a `$(` around the request, in either script
    for rel in ["deploy/install.sh", "deploy/uninstall.sh"] {
        let t = read(rel);
        for (i, line) in t.lines().enumerate() {
            assert!(
                !(line.contains("window-successor") && line.contains("$(")),
                "{rel}:{}: window-successor inside a command substitution",
                i + 1
            );
        }
    }
}

/// Lot 2.4c: the package_handover block (with the upgrade_handover one it
/// calls) under stubs: `$T/calls` records the steps, `$T/proc` stands for
/// /proc (the hook's line: 900 this script, 800 the scriptlet, 700 the
/// package manager started at 7000), `$T/admin-rc` is `nn-admin
/// window-successor`'s exit status.
fn pkg_case(name: &str) -> PathBuf {
    let dir = case_dir(name);
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("txn")).unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow")).unwrap();
    for r in ["northnarrow-agent", "northnarrow-watchdog"] {
        fs::write(dir.join("bin").join(r), format!("old {r}")).unwrap();
    }
    for (pid, ppid, start) in [(900, 800, 9000), (800, 700, 8000), (700, 1, 7000)] {
        fs::create_dir_all(dir.join(format!("proc/{pid}"))).unwrap();
        // the command holds a space and a parenthesis: read past its last one
        fs::write(
            dir.join(format!("proc/{pid}/stat")),
            format!(
                "{pid} (a) b (c) S {ppid} 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {start} 1 1\n"
            ),
        )
        .unwrap();
    }
    write_exec(
        &dir.join("bin/nn-admin"),
        "echo \"nn-admin $*\" >> \"$T/calls\"\nrc=$(cat \"$T/admin-rc\" 2>/dev/null || echo 0)\n\
         [ \"$rc\" = 0 ] || echo 'refused: the scriptlet runs no configure hook of our package' >&2\nexit \"$rc\"",
    );
    dir
}

fn pkg_run(dir: &Path, prelude: &str, cmd: &str) -> (i32, String, String) {
    let script = format!(
        "set -uo pipefail\nNN_SELF=install.sh\nT=$1\nexport T\nBIN_DIR=$T/bin\nBPFFS_ROOT=$T/bpf/northnarrow\nETC_DIR=$T/etc\n\
         UPGRADE_TXN_ROOT=$T/txn\nPKG_HANDOVER_FILE=$T/txn/package-handover\n\
         PKG_ROLLED_BACK_FILE=$T/txn/package-rolled-back\nPKG_RESTART_FILE=$T/pkg-restart\n\
         NN_TEST_PROC=$T/proc\nNN_TEST_PPID=800\nNN_TEST_BOOT_ID_FILE=$T/boot_id\nGRANT_KEY=\nold_ver='agent 0.1'\nUNITS_TO_RESTART=(northnarrow-watchdog northnarrow-agent)\n\
         RUN_DIR=$T/run\nROLLBACK_LOCK=$T/run/upgrade-rollback.lock\n\
         TXN_DIR=\nTXN=0\nWINDOW_OPENED=0\nNN_WINDOW_INHERITED=0\nNN_PKG_WINDOW=1\nNN_WINDOW_GENERATION=5\n\
         c() {{ echo \"$*\" >> \"$T/calls\"; }}\n\
         install() {{ [ \"$1\" = -d ] && mkdir -p -- \"${{@: -1}}\"; }}\n\
         systemctl() {{ c systemctl \"$@\"; case $1 in is-active) [ ! -e \"$T/agent-down\" ] || {{ cat \"$T/agent-state\" 2>/dev/null; false; }};; *) return 0;; esac; }}\n\
         systemd-detect-virt() {{ [ -e \"$T/chroot\" ]; }}\n\
         logger() {{ c logger \"$@\"; }}\ntxn_targets() {{ echo \"$BIN_DIR/northnarrow-agent\"; }}\n\
         txn_backup() {{ c txn_backup; [ ! -e \"$T/backup-fails\" ] && txn_targets > \"$TXN_DIR/targets\" && : > \"$TXN_DIR/records\" && : > \"$TXN_DIR/absent\"; }}\n\
         nn_admin_knows() {{ [ ! -e \"$T/old-admin\" ]; }}\n\
         open_trusted_installer_window() {{ c open_window \"$1\"; [ ! -e \"$T/window-refused\" ]; }}\n\
         nn_record_window() {{ c record_window \"$1\"; }}\nstop_nn_units() {{ c stop_nn_units; [ ! -e \"$T/stop-refused\" ]; }}\n\
         nn_unit_has_procs() {{ return 1; }}\nread_own_prog_ids() {{ echo 17; }}\n\
         purge_pin_root() {{ c purge_pin_root; }}\nwait_own_programs_unloaded() {{ c wait_unloaded; }}\n\
         txn_on_exit() {{ c txn_on_exit \"$TXN_PHASE\"; }}\n\
         {}\n{}\n{}\n{}\nhandover_move_root() {{ c handover_move_root; }}\nhandover_drop_leftover() {{ c drop_leftover; }}\n\
         HANDOVER_STATE=$T/handover.state\n{prelude}\n{cmd}\n",
        block("deploy/install.sh", "fsync_paths"),
        block("deploy/install.sh", "rollback_lock"),
        block("deploy/install.sh", "upgrade_handover"),
        block("deploy/install.sh", "package_handover"),
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(dir)
        .env_remove("PKG_HANDOVER_FILE")
        .output()
        .expect("bash runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Named test (lot 2.4c): the package manager above the hook is read from
/// /proc's `stat` past the command's last parenthesis — a command holding
/// spaces and `)` never shifts the fields — as "<pid> <start>" of the
/// scriptlet's parent; an unreadable or malformed line gives nothing.
#[test]
fn the_package_line_s_root_is_read_past_the_command_s_parentheses() {
    let dir = pkg_case("pkg-line-root");
    let (_, out, err) = pkg_run(
        &dir,
        "",
        "pkg_line_root; echo rc=$?; pkg_proc_ppid_start 900",
    );
    assert!(out.contains("700 7000\nrc=0\n800 9000"), "{out}{err}");
    fs::write(dir.join("proc/700/stat"), "700 (x) S 1 1\n").unwrap();
    let (_, out, _) = pkg_run(&dir, "", "pkg_line_root; echo rc=$?");
    assert_eq!(out.trim(), "rc=1");
    fs::remove_dir_all(dir.join("proc/800")).unwrap();
    let (_, out, _) = pkg_run(&dir, "", "pkg_line_root; echo rc=$?");
    assert_eq!(out.trim(), "rc=1");
}

/// Named test (lot 2.4c): the pre-unpack hook of an upgrade never stops
/// the agent: it backs the installed files up, keeps the role binaries by
/// their inodes (`.nn-prev`), writes the state (transaction, version,
/// units, window, the line's root) and drops the abort hook's restart
/// list — the window left open for the unpack. A state an earlier,
/// unfinished transaction left is dropped first; a line it cannot read or
/// files it cannot back up leave nothing behind (the stop path follows).
#[test]
fn the_pre_unpack_hook_keeps_the_agent_running_and_its_files_kept() {
    use std::os::unix::fs::MetadataExt;
    let dir = pkg_case("pkg-prepare");
    fs::write(dir.join("pkg-restart"), "northnarrow-agent\n").unwrap();
    fs::create_dir_all(dir.join("txn/old")).unwrap();
    fs::write(dir.join("txn/package-rolled-back"), "failed=x\n").unwrap();
    fs::write(
        dir.join("txn/package-handover"),
        format!("txn={}/txn/old\n", dir.display()),
    )
    .unwrap();
    let (st, out, err) = pkg_run(
        &dir,
        "",
        "pkg_handover_prepare; echo \"rc=$? W=$NN_PKG_WINDOW\"",
    );
    assert_eq!(st, 0, "{out}{err}");
    assert!(out.contains("rc=0 W=0"), "{out}{err}");
    assert!(
        out.contains("an earlier package transaction's state"),
        "{out}"
    );
    assert!(
        !dir.join("txn/old").exists(),
        "the earlier transaction's copies dropped"
    );
    assert!(!dir.join("txn/package-rolled-back").exists());
    assert!(
        !dir.join("pkg-restart").exists(),
        "nothing for an abort hook to start"
    );
    let state = fs::read_to_string(dir.join("txn/package-handover")).unwrap();
    let field = |k: &str| {
        state
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .unwrap_or_else(|| panic!("no {k}: {state}"))
            .to_string()
    };
    assert_eq!(field("old_ver"), "agent 0.1");
    assert_eq!(field("units"), "northnarrow-watchdog northnarrow-agent");
    assert_eq!(field("window"), "5");
    assert_eq!(field("root"), "700 7000");
    let txn = PathBuf::from(field("txn"));
    assert!(
        txn.starts_with(dir.join("txn"))
            && txn.join("targets").is_file()
            && txn.join("enabled").is_file()
    );
    for r in ["northnarrow-agent", "northnarrow-watchdog"] {
        let a = fs::metadata(dir.join("bin").join(r)).unwrap();
        let b = fs::metadata(dir.join("bin").join(format!(".{r}.nn-prev"))).unwrap();
        assert_eq!(
            (a.dev(), a.ino()),
            (b.dev(), b.ino()),
            "{r} kept by its inode"
        );
    }
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(
        calls.contains("txn_backup") && !calls.contains("stop"),
        "{calls}"
    );

    for (case, knob) in [
        ("pkg-prepare-noline", "noline"),
        ("pkg-prepare-nobackup", "backup-fails"),
        ("pkg-prepare-nolink", "ln-fails"),
    ] {
        let dir = pkg_case(case);
        if knob == "noline" {
            fs::remove_dir_all(dir.join("proc/700")).unwrap();
        } else {
            fs::write(dir.join(knob), "").unwrap();
        }
        // the second role's link fails: the first one's is dropped too; the
        // watchdog not running (the re-check of #694, N5): no gate either
        let ln = "ln() { case \"$*\" in *watchdog*) [ ! -e \"$T/ln-fails\" ] || return 1;; esac; command ln \"$@\"; }\n\
                  systemctl() { c systemctl \"$@\"; [[ $1 != is-active || $* != *watchdog* ]]; }";
        let (_, out, err) = pkg_run(&dir, ln, "pkg_handover_prepare; echo rc=$?");
        assert!(
            out.contains("rc=1") && err.contains("the agent is stopped for the unpack"),
            "{case}: {out}{err}"
        );
        assert!(!dir.join("txn/package-handover").exists(), "{case}");
        assert!(!dir.join("run/upgrade-rollback.lock").exists(), "{case}");
        assert!(
            !dir.join("bin/.northnarrow-agent.nn-prev").exists(),
            "{case}"
        );
        assert_eq!(
            fs::read_dir(dir.join("txn")).unwrap().count(),
            0,
            "{case}: no copies left"
        );
    }
}

/// Named test (lot 2.4c): the state the pre-unpack hook wrote is read
/// field by field, never run: a transaction outside the host's root, a
/// `..`, one with no targets, a unit not ours, a malformed window or root,
/// a symbolic link — each ignored (said), nothing set; a well-formed one
/// gives the configure step its transaction, version and units.
#[test]
fn the_package_state_is_read_field_by_field_or_ignored() {
    let dir = pkg_case("pkg-load");
    let t = dir.display().to_string();
    fs::create_dir_all(dir.join("txn/t1")).unwrap();
    fs::write(dir.join("txn/t1/targets"), "x\n").unwrap();
    fs::create_dir_all(dir.join("txn/t2")).unwrap();
    let load = "UNITS_TO_RESTART=(); pkg_handover_load; echo \"rc=$? H=${PKG_HANDOVER:-0} TXN=$TXN_DIR U=${UNITS_TO_RESTART[*]:-} V=$old_ver\"";
    let ok = format!(
        "txn={t}/txn/t1\nold_ver=agent 0.0.9\nunits=northnarrow-agent\nwindow=6\nroot=700 7000\n"
    );
    fs::write(dir.join("txn/package-handover"), &ok).unwrap();
    let (_, out, err) = pkg_run(&dir, "", load);
    assert!(
        out.contains(&format!(
            "rc=0 H=1 TXN={t}/txn/t1 U=northnarrow-agent V=agent 0.0.9"
        )),
        "{out}{err}"
    );
    for (bad, why) in [
        (
            "txn=/var/lib/elsewhere\n".to_string(),
            "names no transaction",
        ),
        (format!("txn={t}/txn/t1/../t1\n"), "names no transaction"),
        (format!("txn={t}/txn/t2\n"), "names no transaction"),
        (
            format!("txn={t}/txn/t1\nunits=northnarrow-agent sshd\n"),
            "a unit not ours",
        ),
        (format!("txn={t}/txn/t1\nwindow=6;x\n"), "malformed"),
        (format!("txn={t}/txn/t1\nroot=700\n"), "malformed"),
        (format!("txn=$(touch {t}/pwned)\n"), "names no transaction"),
    ] {
        fs::write(dir.join("txn/package-handover"), &bad).unwrap();
        let (_, out, err) = pkg_run(&dir, "", load);
        assert!(out.contains("rc=1 H=0 TXN= U="), "{bad}: {out}{err}");
        assert!(err.contains(why), "{bad}: {err}");
    }
    assert!(!dir.join("pwned").exists(), "never sourced");
    // lot 2.4c (item 2): a state prepared in another boot is not resumed —
    // dropped (its copies and kept links too), said, a plain configure
    fs::write(dir.join("boot_id"), "boot-2\n").unwrap();
    fs::write(
        dir.join("txn/package-handover"),
        format!("{ok}boot=boot-1\n"),
    )
    .unwrap();
    fs::write(dir.join("bin/.northnarrow-agent.nn-prev"), "old").unwrap();
    let (_, out, err) = pkg_run(&dir, "", load);
    assert!(out.contains("rc=1 H=0"), "{out}{err}");
    assert!(out.contains("prepared in another boot"), "{out}");
    assert!(!dir.join("txn/t1").exists() && !dir.join("txn/package-handover").exists());
    assert!(!dir.join("bin/.northnarrow-agent.nn-prev").exists());
    fs::create_dir_all(dir.join("txn/t1")).unwrap();
    fs::write(dir.join("txn/t1/targets"), "x\n").unwrap();
    fs::write(
        dir.join("txn/package-handover"),
        format!("{ok}boot=boot-2\n"),
    )
    .unwrap();
    let (_, out, err) = pkg_run(&dir, "", load);
    assert!(out.contains("rc=0 H=1"), "the same boot: {out}{err}");
    fs::remove_file(dir.join("boot_id")).unwrap();
    fs::remove_file(dir.join("txn/package-handover")).unwrap();
    fs::write(dir.join("elsewhere"), &ok).unwrap();
    std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join("txn/package-handover")).unwrap();
    let (_, out, err) = pkg_run(&dir, "", load);
    assert!(
        out.contains("rc=1 H=0") && err.contains("not a regular file"),
        "{out}{err}"
    );
}

/// Named test (lot 2.4c): the configure step of a prepared transaction —
/// under the same package manager's process the pre-unpack hook's window
/// is inherited (none opened), the INSTALLED files named to the running
/// agent, then its stop, then its pin root moved aside (never purged);
/// refused (signed by the agent), the purge path, said, the kept inodes
/// dropped; under another package manager's process (apt's second dpkg)
/// a new window needs the key — without one nothing is stopped and the
/// state is kept for a retry; a refused stop changes nothing either; an
/// agent that no longer runs gives a plain start, the state dropped.
#[test]
fn the_configure_step_hands_the_hooks_over_or_purges_or_changes_nothing() {
    let t = |d: &Path| d.display().to_string();
    let prepared = |name: &str| {
        let dir = pkg_case(name);
        let (_, out, err) = pkg_run(&dir, "", "pkg_handover_prepare >/dev/null; echo rc=$?");
        assert!(out.contains("rc=0"), "{out}{err}");
        fs::remove_file(dir.join("calls")).unwrap();
        dir
    };
    let stop = "pkg_handover_load && pkg_handover_stop; echo \"rc=$? H=$HANDOVER TXN=$TXN PHASE=${TXN_PHASE:-}\"";

    let ok = prepared("pkg-configure-ok");
    let (st, out, err) = pkg_run(&ok, "", stop);
    assert_eq!(st, 0, "{out}{err}");
    assert!(out.contains("rc=0 H=1 TXN=1 PHASE=stop"), "{out}{err}");
    let calls = fs::read_to_string(ok.join("calls")).unwrap();
    let at = |what: &str| {
        calls
            .find(what)
            .unwrap_or_else(|| panic!("no `{what}`: {calls}"))
    };
    assert!(
        !calls.contains("open_window"),
        "the pre-unpack hook's window: {calls}"
    );
    assert!(calls.contains("record_window inherited"), "{calls}");
    assert!(calls.contains(&format!(
        "nn-admin window-successor --agent {0}/bin/northnarrow-agent --watchdog {0}/bin/northnarrow-watchdog",
        t(&ok)
    )));
    assert!(
        at("window-successor") < at("stop_nn_units")
            && at("stop_nn_units") < at("handover_move_root")
    );
    assert!(!calls.contains("purge_pin_root"), "{calls}");
    assert!(
        ok.join("bin/.northnarrow-agent.nn-prev").exists(),
        "kept for a rollback"
    );

    let refused = prepared("pkg-configure-refused");
    fs::write(refused.join("admin-rc"), "1").unwrap();
    let (_, out, err) = pkg_run(&refused, "", stop);
    assert!(out.contains("rc=0 H=0 TXN=1"), "{out}{err}");
    assert!(
        err.contains("did not take the package's binaries") && err.contains("the purge path"),
        "{err}"
    );
    let calls = fs::read_to_string(refused.join("calls")).unwrap();
    assert!(
        calls.contains("purge_pin_root") && !calls.contains("handover_move_root"),
        "{calls}"
    );
    // the fix round of #674 (P2-A): the purge path keeps the role links
    // until the commit too (a refused stop retries with them; a rollback
    // puts the role binaries back by their own inodes)
    assert!(
        refused.join("bin/.northnarrow-agent.nn-prev").exists(),
        "kept until the commit"
    );

    // apt: the configure step under another dpkg
    let apt = prepared("pkg-configure-apt");
    fs::write(
        apt.join("proc/700/stat"),
        "700 (dpkg) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 7777 1 1\n",
    )
    .unwrap();
    let (st, out, err) = pkg_run(&apt, "", stop);
    assert_eq!(st, 1, "{out}{err}");
    assert!(
        err.contains("needs the trusted-installer key") && err.contains("keeps running, protected"),
        "{err}"
    );
    assert!(
        !fs::read_to_string(apt.join("calls"))
            .unwrap_or_default()
            .contains("stop_nn_units")
    );
    assert!(
        apt.join("txn/package-handover").exists(),
        "kept for a retry"
    );
    let (st, out, err) = pkg_run(&apt, "GRANT_KEY=$T/key", stop);
    assert_eq!(st, 0, "{out}{err}");
    let calls = fs::read_to_string(apt.join("calls")).unwrap();
    assert!(
        calls.contains(&format!("open_window {}/key", t(&apt))),
        "{calls}"
    );
    assert!(calls.find("open_window").unwrap() < calls.find("window-successor").unwrap());

    let wedged = prepared("pkg-configure-stop-refused");
    fs::write(wedged.join("stop-refused"), "").unwrap();
    let (st, _, err) = pkg_run(&wedged, "", stop);
    assert_eq!(st, 1);
    assert!(
        err.contains("refused its controlled stop") && err.contains("keeps running, protected"),
        "{err}"
    );
    assert!(
        !fs::read_to_string(wedged.join("calls"))
            .unwrap()
            .contains("txn_on_exit"),
        "nothing to roll back"
    );
    assert!(wedged.join("txn/package-handover").exists());

    let gone = prepared("pkg-configure-agent-gone");
    fs::write(gone.join("agent-down"), "").unwrap();
    let (_, out, err) = pkg_run(&gone, "", stop);
    assert!(out.contains("rc=0 H=0 TXN=0"), "{out}{err}");
    assert!(err.contains("a plain start"), "{err}");
    assert!(!gone.join("txn/package-handover").exists());
    assert!(!gone.join("bin/.northnarrow-agent.nn-prev").exists());
}

/// Named test (lot 2.4c, item 2): a configure step killed after the agent's
/// stop leaves the previous set enforcing from the handover directory until
/// the boot ends; the next configure finds the agent not running and starts
/// the units as a plain start — but the original inodes that set protects
/// stay kept (`.nn-keep`, `.nn-prev`: ext4 hands a freed number to the next
/// file, which the set would refuse), named with the boot, until that set
/// is gone (the directory removed, or another boot). Meanwhile a new
/// pre-unpack hook takes no handover (its links would replace them). Only
/// our links' names are ever removed.
#[test]
fn a_configure_step_killed_after_the_stop_keeps_the_inodes_until_the_previous_set_goes() {
    use std::os::unix::fs::MetadataExt;
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let dir = pkg_case("pkg-keep-deferred");
    fs::write(dir.join("bin/nn-admin"), "old admin").unwrap();
    fs::write(dir.join("boot_id"), "boot-1\n").unwrap();
    let t = dir.display().to_string();
    let prelude = format!(
        "pkg_keep_list() {{ echo {t}/bin/nn-admin; }}\neval \"$(declare -f pkg_keep_files | sed 's#\\$f == /usr/\\*#$f == $T/*#')\""
    );
    let keep = dir.join("bin/.nn-admin.nn-keep");
    let prev = dir.join("bin/.northnarrow-agent.nn-prev");
    let deferred = dir.join("txn/package-handover.keep-deferred");
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_prepare >/dev/null; echo rc=$?",
    );
    assert!(out.contains("rc=0"), "{out}{err}");
    let (admin0, agent0) = (ino(&keep), ino(&prev));
    // the unpack replaced the files (new inodes; a link whose path still
    // holds its inode frees no number when it goes — the fix round of #674)
    for f in ["bin/northnarrow-agent", "bin/nn-admin"] {
        fs::remove_file(dir.join(f)).unwrap();
        fs::write(dir.join(f), "new").unwrap();
    }

    // killed after the stop: no agent runs, its set is in the handover directory
    fs::write(dir.join("agent-down"), "").unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_load && pkg_handover_stop; echo \"rc=$? H=$HANDOVER\"",
    );
    // lab r7: nothing can start or configure in this boot (that set took no
    // successor beyond the window and refuses the configure step's writes):
    // the step fails, naming the boot and the key, never a plain start
    assert!(out.contains("rc=3 H=0"), "{out}{err}");
    assert!(err.contains("no agent can start in this boot"), "{err}");
    assert!(
        err.contains("reboot") && err.contains("NN_GRANT_KEY="),
        "{err}"
    );
    assert!(!err.contains("a plain start"), "{err}");
    assert!(out.contains("stay kept until it goes"), "{out}");
    assert_eq!(ino(&keep), admin0, "the protected inode stays kept");
    assert_eq!(ino(&prev), agent0, "the previous agent's inode stays kept");
    assert!(!dir.join("txn/package-handover").exists());
    let rec = fs::read_to_string(&deferred).unwrap();
    assert!(rec.starts_with("boot=boot-1\n"), "{rec}");
    assert!(rec.contains(&format!("link={}", keep.display())), "{rec}");
    assert!(rec.contains(&format!("link={}", prev.display())), "{rec}");

    // the same boot, that set still there: kept; a new pre-unpack hook stops the agent instead
    let (_, out, err) = pkg_run(&dir, &prelude, "pkg_keep_deferred_drop; echo rc=$?");
    assert!(out.contains("rc=1"), "{out}{err}");
    assert!(keep.exists() && prev.exists() && deferred.exists());
    fs::remove_file(dir.join("agent-down")).unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_prepare >/dev/null; echo rc=$?",
    );
    assert!(out.contains("rc=1"), "{out}{err}");
    assert!(
        err.contains("no handover — the agent is stopped for the unpack"),
        "{err}"
    );
    assert_eq!(
        ino(&keep),
        admin0,
        "not replaced by the new transaction's link"
    );
    assert!(!dir.join("txn/package-handover").exists());

    // that set gone: the links go, the files stay
    fs::remove_dir(dir.join("bpf/northnarrow-handover")).unwrap();
    let (_, out, err) = pkg_run(&dir, &prelude, "pkg_keep_deferred_drop; echo rc=$?");
    assert!(out.contains("rc=0") && out.contains("let go"), "{out}{err}");
    assert!(!keep.exists() && !prev.exists() && !deferred.exists());
    assert!(dir.join("bin/nn-admin").exists() && dir.join("bin/northnarrow-agent").exists());

    // another boot: let go even with a directory of that name; only our links' names
    fs::create_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    fs::write(&keep, "x").unwrap();
    fs::write(dir.join("bin/.x.nn-keep"), "y").unwrap();
    fs::write(
        &deferred,
        format!(
            "boot=boot-0\nlink={k}\nlink={t}/bin/nn-admin\nlink={t}/bin/../bin/.x.nn-keep\n",
            k = keep.display()
        ),
    )
    .unwrap();
    let (_, out, err) = pkg_run(&dir, &prelude, "pkg_keep_deferred_drop; echo rc=$?");
    assert!(out.contains("rc=0"), "{out}{err}");
    assert!(!keep.exists() && !deferred.exists());
    assert!(dir.join("bin/nn-admin").exists(), "not one of our links");
    assert!(dir.join("bin/.x.nn-keep").exists(), "a path with `..`");
}

/// Named test (lot 2.4d, item 2): a configure step killed after the
/// agent's stop and the move of its pin root, run again: the installed
/// agent (the running set's named successor) is started FIRST, its signed
/// word read for the window the stop was asked in, then the watchdog — no
/// key needed for those starts; the transaction goes once the old set is
/// released, the units' health is checked at the end, and the step's
/// writes still need the new agent's window. A start that does not take
/// over keeps the old set enforcing (the boot's message); a set still at
/// the canonical root (the move never happened) is never started beside.
#[test]
fn a_configure_step_killed_after_the_stop_starts_the_successor_first_when_run_again() {
    let dir = pkg_case("pkg-resume-successor");
    fs::write(dir.join("boot_id"), "boot-1\n").unwrap();
    write_exec(
        &dir.join("bin/nn-admin"),
        "echo \"nn-admin $* gen=${NN_WINDOW_GENERATION:-}\" >> \"$T/calls\"\n\
         case $1 in handover-state) [ -e \"$T/released\" ] && echo \"released ${NN_WINDOW_GENERATION:-}\" ;; esac\nexit 0",
    );
    let prelude = "HANDOVER_WAIT=2\nsystemctl() { c systemctl \"$@\"; case $1 in \
        is-active) [ ! -e \"$T/agent-down\" ]; return ;; \
        start) [ ! -e \"$T/run/upgrade-rollback.lock\" ] || return 1; \
               if [ \"$2\" = northnarrow-agent.service ] && [ -e \"$T/takes-over\" ]; then \
               rm -f \"$T/agent-down\"; rm -rf \"$T/bpf/northnarrow-handover\"; : > \"$T/released\"; fi ;; \
        esac; return 0; }";
    let (_, out, err) = pkg_run(&dir, prelude, "pkg_handover_prepare >/dev/null; echo rc=$?");
    assert!(out.contains("rc=0"), "{out}{err}");
    // the configure step: the stop asked in the pre-unpack hook's window 5,
    // the root moved — then killed (nothing after the move ran)
    let (_, out, err) = pkg_run(
        &dir,
        prelude,
        "pkg_handover_load && pkg_handover_stop; echo \"rc=$? H=$HANDOVER\"",
    );
    assert!(out.contains("rc=0 H=1"), "{out}{err}");
    let state = fs::read_to_string(dir.join("txn/package-handover")).unwrap();
    let txn = PathBuf::from(
        state
            .lines()
            .find_map(|l| l.strip_prefix("txn="))
            .expect("txn"),
    );
    assert_eq!(
        fs::read_to_string(txn.join("stop-window")).unwrap().trim(),
        "5"
    );
    fs::write(dir.join("agent-down"), "").unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    for f in ["bin/northnarrow-agent", "bin/northnarrow-watchdog"] {
        fs::remove_file(dir.join(f)).unwrap();
        fs::write(dir.join(f), "new").unwrap();
    }
    let calls = dir.join("calls");

    // 1. a start that does not take over: the old set stays, the boot's word
    fs::write(&calls, "").unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        prelude,
        "pkg_handover_load && pkg_handover_stop; echo \"rc=$? R=$PKG_RESUMED\"",
    );
    assert!(out.contains("rc=3 R=0"), "{out}{err}");
    assert!(err.contains("did not take over"), "{err}");
    assert!(err.contains("no agent can start in this boot"), "{err}");
    let c = fs::read_to_string(&calls).unwrap();
    assert!(
        c.contains("systemctl start northnarrow-agent.service"),
        "{c}"
    );
    assert!(
        !c.contains("systemctl start northnarrow-watchdog.service"),
        "{c}"
    );
    assert!(dir.join("bpf/northnarrow-handover").exists());

    // 2. that set gone, the same kill again, and the start takes over:
    // agent first, then the watchdog
    fs::remove_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    fs::remove_file(dir.join("agent-down")).unwrap();
    let (_, out, err) = pkg_run(&dir, prelude, "pkg_handover_prepare >/dev/null; echo rc=$?");
    assert!(out.contains("rc=0"), "{out}{err}");
    let (_, out, err) = pkg_run(
        &dir,
        prelude,
        "pkg_handover_load && pkg_handover_stop; echo \"rc=$? H=$HANDOVER\"",
    );
    assert!(out.contains("rc=0 H=1"), "{out}{err}");
    let state = fs::read_to_string(dir.join("txn/package-handover")).unwrap();
    let txn = PathBuf::from(
        state
            .lines()
            .find_map(|l| l.strip_prefix("txn="))
            .expect("txn"),
    );
    fs::write(dir.join("agent-down"), "").unwrap();
    fs::create_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    fs::write(dir.join("takes-over"), "").unwrap();
    // the killed step's gate is held: the resume lifts it before its starts
    // (the re-check of #694, N5)
    assert!(dir.join("run/upgrade-rollback.lock").is_dir());
    fs::write(&calls, "").unwrap();
    // a list an earlier run left goes too
    fs::write(dir.join("pkg-restart"), "northnarrow-agent\n").unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        prelude,
        "NN_WINDOW_GENERATION=9; pkg_handover_load && pkg_handover_stop; echo \"rc=$? R=$PKG_RESUMED H=$PKG_HANDOVER U=${UNITS_TO_RESTART[*]} UP=$UPGRADE\"; \
         pkg_configure_window; echo \"w=$?\"; GRANT_KEY=k pkg_configure_window; echo \"wk=$?\"",
    );
    assert!(
        out.contains("rc=0 R=1 H=0 U=northnarrow-agent northnarrow-watchdog UP=1"),
        "{out}{err}"
    );
    assert!(out.contains("runs again on its own set"), "{out}");
    assert!(!dir.join("run/upgrade-rollback.lock").exists());
    let c = fs::read_to_string(&calls).unwrap();
    let agent = c
        .find("systemctl start northnarrow-agent.service")
        .expect("the agent started");
    let watchdog = c
        .find("systemctl start northnarrow-watchdog.service")
        .expect("the watchdog started");
    assert!(agent < watchdog, "the successor first: {c}");
    assert!(
        c.contains("nn-admin handover-state") && c.contains("gen=5"),
        "the word read for the stop's window: {c}"
    );
    assert!(!txn.exists(), "the transaction goes once released");
    assert!(!dir.join("txn/package-handover").exists());
    assert!(
        !dir.join("bin/.northnarrow-agent.nn-prev").exists(),
        "the old set released: its inodes let go"
    );
    // no restart list left (lab r1, KK2R): a run again with the key would
    // take the branch of units the pre-unpack hook stopped while the
    // resumed agent runs, open no window and fail on its first write
    assert!(
        !dir.join("pkg-restart").exists(),
        "the resumed agent runs: no restart list"
    );
    // the step's writes: the new agent's window, with the key
    assert!(out.contains("w=1") && out.contains("wk=0"), "{out}{err}");
    assert!(err.contains("needs its window"), "{err}");
    assert!(c.contains("open_window k"), "{c}");

    // 3. the set still at the canonical root (killed between the stop and
    // the move): nothing is started beside it
    let (_, out, err) = pkg_run(&dir, prelude, "pkg_handover_prepare >/dev/null; echo rc=$?");
    assert!(out.contains("rc=0"), "{out}{err}");
    fs::remove_file(dir.join("agent-down")).ok();
    let (_, out, err) = pkg_run(
        &dir,
        prelude,
        "pkg_handover_load && pkg_handover_stop; echo \"rc=$?\"",
    );
    assert!(out.contains("rc=0"), "{out}{err}");
    fs::write(dir.join("agent-down"), "").unwrap();
    fs::write(dir.join("bpf/northnarrow/link_file_open_deny"), "").unwrap();
    fs::write(&calls, "").unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        prelude,
        "pkg_handover_load && pkg_handover_stop; echo \"rc=$? R=$PKG_RESUMED\"",
    );
    assert!(out.contains("rc=3 R=0"), "{out}{err}");
    let c = fs::read_to_string(&calls).unwrap();
    assert!(!c.contains("systemctl start"), "{c}");
    // the main body: a resumed successor's step asks for its window
    // before any write
    let install = read("deploy/install.sh");
    assert!(
        install.contains(
            "        pkg_handover_stop || exit 1\n        # lot 2.4d (item 2): the successor resumed — this step's writes\n        # need its window\n        if (( PKG_RESUMED )); then pkg_configure_window || exit 1; fi\n"
        ),
        "the configure step's window after a resume"
    );
}

/// Named test (the fix round of #674, P1): a real package upgrade
/// interrupted before its configure step rewrote the install manifest (a
/// power loss, a crash, a reboot after the unpack or after the stop): the
/// boot refuses the new agent, whose binaries the manifest does not name.
/// The configure step run after that boot finds no transaction of this
/// boot, no restart list, the agent not running and its units enabled: it
/// starts them once it rewrote the manifest and checks their health — never
/// "installed" with no agent and no word. One that does not come up fails
/// the step, saying what to do, the other boot's copies kept until a step
/// passes; units not enabled (a first install) are not started; the rpm's
/// %posttrans checks what its %post started.
#[test]
fn a_configure_step_after_a_boot_that_refused_the_new_agent_starts_it_or_fails() {
    let other_boot = |lab: &Lab| -> PathBuf {
        let txn = lab.root.join("txn/20261201T000000Z-1");
        fs::create_dir_all(txn.join("backup")).unwrap();
        fs::write(txn.join("targets"), "/usr/bin/northnarrow-agent\n").unwrap();
        fs::write(
            lab.root.join("txn/package-handover"),
            format!(
                "txn={}\nold_ver=agent 0.0.1\nunits=northnarrow-watchdog northnarrow-agent\nwindow=5\nroot=700 7000\nboot=a-boot-before\nat=x\n",
                txn.display()
            ),
        )
        .unwrap();
        txn
    };
    let boot = |lab: &Lab, enabled: bool| {
        let r = lab.install("new", &["--source-tree"]);
        assert_eq!(r.status, 0, "{r:#?}");
        if enabled {
            assert!(lab.systemctl(&[
                "enable",
                "northnarrow-agent.service",
                "northnarrow-watchdog.service"
            ]));
        }
        // the boot refused the installed agent
        fs::write(lab.root.join("state.northnarrow-agent"), "failed\n").unwrap();
    };
    let started = |r: &Run| {
        r.calls
            .iter()
            .any(|c| c.starts_with("started northnarrow-agent"))
    };

    let lab = Lab::new("pkg-resume");
    boot(&lab, true);
    let txn = other_boot(&lab);
    let r = lab.package(&["--package-configure"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(r.stdout.contains("this configure step starts northnarrow-agent northnarrow-watchdog once it rewrote the install manifest"), "{r:#?}");
    assert!(started(&r), "{r:#?}");
    assert!(r.stdout.contains("health check passed"), "{r:#?}");
    assert_eq!(lab.state("northnarrow-agent"), "active");
    assert!(
        !txn.exists() && !lab.root.join("txn/package-handover").exists(),
        "the copies go once it passed"
    );
    assert!(!lab.root.join("pkg-restart").exists());

    // an agent that does not come up: the step fails, saying so; the copies stay
    let lab = Lab::new("pkg-resume-unhealthy");
    lab.binaries(
        "new",
        Build {
            agent_fail: "health",
            ..NEW
        },
    );
    boot(&lab, true);
    let txn = other_boot(&lab);
    let r = lab.package(&["--package-configure"]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(r.stderr.contains("did not pass its health check"), "{r:#?}");
    assert!(
        r.stderr.contains("stay in") && r.stderr.contains("until a configure step passes"),
        "{r:#?}"
    );
    assert!(
        txn.join("backup").is_dir(),
        "kept: the previous version's files"
    );
    assert!(
        lab.root.join("pkg-restart").exists(),
        "kept for the configure step run again"
    );

    // the rpm: %post starts, %posttrans checks
    let lab = Lab::new("pkg-resume-rpm");
    boot(&lab, true);
    other_boot(&lab);
    let r = lab.package(&["--package-configure", "--defer-health-check"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(started(&r) && r.stdout.contains("%posttrans"), "{r:#?}");
    let r = lab.package(&["--package-verify"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(r.stdout.contains("health check passed"), "{r:#?}");

    // no state at all (a boot after a kill past the stop): the same start
    let lab = Lab::new("pkg-resume-no-state");
    boot(&lab, true);
    let r = lab.package(&["--package-configure"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        started(&r) && r.stdout.contains("health check passed"),
        "{r:#?}"
    );

    // units not enabled (a first install): nothing started, as before
    let lab = Lab::new("pkg-resume-not-enabled");
    boot(&lab, false);
    let r = lab.package(&["--package-configure"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        !started(&r) && !lab.root.join("pkg-restart").exists(),
        "{r:#?}"
    );

    // an agent that runs: nothing to start (the step runs in its window)
    let dir = pkg_case("pkg-resume-running");
    let probe = "UPGRADE=0; pkg_resume_units; echo \"rc=$? UP=$UPGRADE\"; [ -e \"$PKG_RESTART_FILE\" ] && echo listed";
    let (_, out, err) = pkg_run(&dir, "", probe);
    assert!(
        out.contains("rc=0 UP=0") && !out.contains("listed"),
        "{out}{err}"
    );
    fs::write(dir.join("agent-down"), "").unwrap();
    let (_, out, err) = pkg_run(&dir, "", probe);
    assert!(
        out.contains("rc=0 UP=1") && out.contains("listed"),
        "{out}{err}"
    );
}

/// Named test (the fix round of #674, P2-A): no step lets a kept link go
/// while a set of ours that names its inode may still enforce — ext4
/// hands a freed number to the next file, which that set refuses, and a
/// freed previous-agent number would carry the agent's role in it. Four
/// sites, one helper (`pkg_links_let_go`):
/// 1. the previous agent died before the configure step, its set pinned
///    at the canonical root: the step keeps the links and fails (rc 3,
///    reboot, then the configure step), never "a plain start";
/// 2. a new pre-unpack hook in the same boot finds an earlier state whose
///    unpack completed (the agent still runs the previous image): its
///    links stay, no handover (the agent is stopped for the unpack);
///    an earlier state whose unpack did not complete, or of another boot,
///    is dropped and the handover goes on;
/// 3. a refused stop on the purge path keeps the role links for the retry;
/// 4. the commit with a leftover handover directory keeps them, and so
///    does the 2.4b commit (`handover_commit`).
#[test]
fn the_kept_inodes_stay_while_any_set_of_ours_still_names_them() {
    use std::os::unix::fs::MetadataExt;
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let replace = |dir: &Path, what: &str| {
        for f in ["bin/northnarrow-agent", "bin/nn-admin"] {
            fs::remove_file(dir.join(f)).unwrap();
            fs::write(dir.join(f), what).unwrap();
        }
    };
    let setup = |name: &str| {
        let dir = pkg_case(name);
        fs::write(dir.join("bin/nn-admin"), "v1 admin").unwrap();
        fs::write(dir.join("boot_id"), "boot-1\n").unwrap();
        let t = dir.display().to_string();
        let prelude = format!(
            "pkg_keep_list() {{ echo {t}/bin/nn-admin; }}\neval \"$(declare -f pkg_keep_files | sed 's#\\$f == /usr/\\*#$f == $T/*#')\""
        );
        let (_, out, err) = pkg_run(
            &dir,
            &prelude,
            "pkg_handover_prepare >/dev/null; echo rc=$?",
        );
        assert!(out.contains("rc=0"), "{name}: {out}{err}");
        (dir, prelude)
    };
    let links = |dir: &Path| {
        (
            dir.join("bin/.nn-admin.nn-keep"),
            dir.join("bin/.northnarrow-agent.nn-prev"),
        )
    };
    let record =
        |dir: &Path| fs::read_to_string(dir.join("txn/package-handover.keep-deferred")).unwrap();

    // 1. the agent died before the configure step, its set at the canonical root
    let (dir, prelude) = setup("pkg-keep-died");
    let (keep, prev) = links(&dir);
    let (admin1, agent1) = (ino(&keep), ino(&prev));
    replace(&dir, "v2");
    fs::write(dir.join("bpf/northnarrow/link_file_open_deny"), "").unwrap();
    fs::write(dir.join("agent-down"), "").unwrap();
    // a record of this boot already there is added to, never replaced
    let earlier = dir.join("bin/.earlier.nn-keep");
    fs::write(&earlier, "e").unwrap();
    fs::write(
        dir.join("txn/package-handover.keep-deferred"),
        format!("boot=boot-1\nset=handover\nlink={}\n", earlier.display()),
    )
    .unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_load && pkg_handover_stop; echo \"rc=$? H=$HANDOVER\"",
    );
    assert!(out.contains("rc=3 H=0"), "{out}{err}");
    assert!(
        record(&dir).contains(&format!("link={}\n", earlier.display())),
        "the earlier record's link is still named"
    );
    assert!(
        err.contains(&format!(
            "its set still enforces from {}",
            dir.join("bpf/northnarrow").display()
        )),
        "{err}"
    );
    assert!(
        err.contains("no agent can start in this boot") && !err.contains("a plain start"),
        "{err}"
    );
    // the boot refuses a real upgrade's agent until the step rewrote the manifest (P1)
    assert!(
        err.contains("It rewrites the install manifest, starts the agent"),
        "{err}"
    );
    assert_eq!(
        (ino(&keep), ino(&prev)),
        (admin1, agent1),
        "the protected inodes stay kept"
    );
    let rec = record(&dir);
    assert!(
        rec.starts_with("boot=boot-1\n") && rec.contains("set=root\n"),
        "{rec}"
    );
    assert!(rec.contains(&format!("link={}\n", keep.display())), "{rec}");
    assert!(rec.contains(&format!("link={}\n", prev.display())), "{rec}");
    let (_, out, err) = pkg_run(&dir, &prelude, "pkg_keep_deferred_drop; echo rc=$?");
    assert!(
        out.contains("rc=1") && keep.exists() && prev.exists(),
        "{out}{err}"
    );
    // its pins gone: let go
    fs::remove_file(dir.join("bpf/northnarrow/link_file_open_deny")).unwrap();
    let (_, out, err) = pkg_run(&dir, &prelude, "pkg_keep_deferred_drop; echo rc=$?");
    assert!(out.contains("rc=0") && out.contains("let go"), "{out}{err}");
    assert!(!keep.exists() && !prev.exists() && !earlier.exists());

    // 2. a new pre-unpack hook after an unpack that completed, the agent on the previous image
    let (dir, prelude) = setup("pkg-keep-stale");
    let (keep, prev) = links(&dir);
    let (admin1, agent1) = (ino(&keep), ino(&prev));
    replace(&dir, "v2");
    fs::write(dir.join("bpf/northnarrow/link_file_open_deny"), "").unwrap();
    let (_, out, err) = pkg_run(&dir, &prelude, "pkg_handover_prepare; echo rc=$?");
    assert!(out.contains("rc=1"), "{out}{err}");
    assert!(
        err.contains("no handover — the agent is stopped for the unpack"),
        "{err}"
    );
    assert_eq!(
        (ino(&keep), ino(&prev)),
        (admin1, agent1),
        "never re-based on the files in place"
    );
    assert!(!dir.join("txn/package-handover").exists());
    let rec = record(&dir);
    assert!(
        rec.contains("set=root\n") && rec.contains(&format!("link={}\n", prev.display())),
        "{rec}"
    );
    // the agent stopped and its set purged (the stop path): they go at the configure step
    fs::remove_file(dir.join("bpf/northnarrow/link_file_open_deny")).unwrap();
    let (_, out, err) = pkg_run(&dir, &prelude, "pkg_keep_deferred_drop; echo rc=$?");
    assert!(
        out.contains("rc=0") && !keep.exists() && !prev.exists(),
        "{out}{err}"
    );
    // an earlier state whose unpack did not complete: dropped, the handover goes on
    let (dir, prelude) = setup("pkg-keep-stale-not-unpacked");
    fs::write(dir.join("bpf/northnarrow/link_file_open_deny"), "").unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_prepare >/dev/null; echo rc=$?",
    );
    assert!(out.contains("rc=0"), "{out}{err}");
    assert!(!dir.join("txn/package-handover.keep-deferred").exists());
    // another boot's state: no set of that boot is left, dropped
    let (dir, prelude) = setup("pkg-keep-stale-other-boot");
    replace(&dir, "v2");
    fs::write(dir.join("bpf/northnarrow/link_file_open_deny"), "").unwrap();
    fs::write(dir.join("boot_id"), "boot-2\n").unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_prepare >/dev/null; echo rc=$?",
    );
    assert!(out.contains("rc=0"), "{out}{err}");
    let (_, prev) = links(&dir);
    assert_eq!(
        ino(&prev),
        ino(&dir.join("bin/northnarrow-agent")),
        "the new transaction's own link"
    );

    // 3. the purge path, its stop refused: the role links stay for the retry
    let (dir, prelude) = setup("pkg-keep-stop-refused");
    let (_, prev) = links(&dir);
    let agent1 = ino(&prev);
    replace(&dir, "v2");
    fs::write(dir.join("admin-rc"), "1").unwrap();
    fs::write(dir.join("stop-refused"), "").unwrap();
    let (st, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_load && pkg_handover_stop; echo rc=$?",
    );
    assert_eq!(st, 1, "{out}{err}");
    assert!(err.contains("refused its controlled stop"), "{err}");
    assert_eq!(ino(&prev), agent1, "kept for the retry");
    assert!(
        dir.join("txn/package-handover").exists(),
        "the state kept for the retry"
    );

    // 4. the commit with a leftover handover directory: kept, recorded
    let (dir, prelude) = setup("pkg-keep-leftover");
    let (keep, prev) = links(&dir);
    replace(&dir, "v2");
    fs::create_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    // the 2.4b commit alone keeps the role links too
    let (_, out, err) = pkg_run(&dir, &prelude, "handover_commit");
    assert!(
        prev.exists() && out.contains("stay kept by their inodes"),
        "{out}{err}"
    );
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_load; pkg_links_let_go handover; echo kept=$PKG_KEPT; handover_commit",
    );
    assert!(out.contains("kept=1"), "{out}{err}");
    assert!(keep.exists() && prev.exists(), "{out}{err}");
    assert!(record(&dir).contains("set=handover\n"));
    // a new pre-unpack hook meanwhile (no record: a script upgrade's leftover) replaces no link
    fs::remove_file(dir.join("txn/package-handover.keep-deferred")).unwrap();
    let agent2 = ino(&prev);
    let (_, out, err) = pkg_run(&dir, &prelude, "pkg_handover_prepare; echo rc=$?");
    assert!(out.contains("rc=1"), "{out}{err}");
    assert!(
        err.contains("is still there (an earlier upgrade's set): no handover"),
        "{err}"
    );
    assert_eq!(
        ino(&prev),
        agent2,
        "the leftover set's inode is not replaced"
    );
    // that directory gone: the commit lets them go
    fs::remove_dir(dir.join("bpf/northnarrow-handover")).unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_load; pkg_links_let_go handover; echo kept=$PKG_KEPT; handover_commit",
    );
    assert!(
        out.contains("kept=0") && !keep.exists() && !prev.exists(),
        "{out}{err}"
    );
}

/// Named test (lot 2.4c, lab r7): a configure step with no transaction of
/// this boot — the host restarted mid-transaction, the transaction dropped —
/// while the agent runs writes under its protected files only inside its
/// window: with the key it opens one, without the key it refuses before
/// writing anything; with no agent running it needs none.
#[test]
fn a_configure_step_after_a_restart_opens_the_window_or_refuses_first() {
    let dir = pkg_case("pkg-configure-window");
    let stub = "open_trusted_installer_window() { echo \"OPEN $1\"; }";
    let (_, out, err) = pkg_run(&dir, stub, "GRANT_KEY=; pkg_configure_window; echo rc=$?");
    assert!(out.contains("rc=1") && !out.contains("OPEN"), "{out}{err}");
    assert!(
        err.contains("needs its window") && err.contains("NN_GRANT_KEY="),
        "{err}"
    );
    let (_, out, err) = pkg_run(&dir, stub, "GRANT_KEY=/k; pkg_configure_window; echo rc=$?");
    assert!(
        out.contains("OPEN /k") && out.contains("rc=0"),
        "{out}{err}"
    );
    let (_, out, err) = pkg_run(
        &dir,
        stub,
        "GRANT_KEY=; NN_WINDOW_INHERITED=1; pkg_configure_window; echo rc=$?",
    );
    assert!(out.contains("rc=0") && !out.contains("OPEN"), "{out}{err}");
    fs::write(dir.join("agent-down"), "").unwrap();
    let (_, out, err) = pkg_run(&dir, stub, "GRANT_KEY=; pkg_configure_window; echo rc=$?");
    assert!(out.contains("rc=0") && !out.contains("OPEN"), "{out}{err}");
}

/// Named test (lot 2.4c): a rolled-back package transaction is recorded
/// where the package manager's next run reads it — the configure step
/// refuses (said, with the way out) until a new transaction's pre-unpack
/// hook clears it; a deb unpack that failed after the hook prepared drops
/// the prepared links and copies (postrm abort-upgrade), the agent
/// untouched.
#[test]
fn a_rolled_back_package_transaction_is_said_until_the_next_one() {
    let dir = pkg_case("pkg-rolled-back");
    let (_, out, err) = pkg_run(
        &dir,
        "new_ver='agent 0.2'",
        "pkg_handover_rolled_back health 'not healthy'; pkg_rolled_back_check; echo rc=$?",
    );
    assert!(out.contains("rc=1"), "{out}{err}");
    assert!(
        err.contains("rolled back to agent 0.1")
            && err.contains("upgrade to agent 0.2 was ROLLED BACK (health)"),
        "{err}"
    );
    let rec = fs::read_to_string(dir.join("txn/package-rolled-back")).unwrap();
    assert!(
        rec.contains("failed=agent 0.2\nrestored=agent 0.1\nstage=health\n"),
        "{rec}"
    );
    // a new transaction's stop (here the plain stop path) clears it
    let host = Host::new("pkg-rolled-back-stop", &["northnarrow-agent"], false, false);
    fs::write(host.dir.join("pkg-rolled-back"), "failed=x\n").unwrap();
    let r = host.install("stop", true, None);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(!host.dir.join("pkg-rolled-back").exists(), "{r:#?}");

    // the configure step of the rolled-back transaction refuses, said
    let host = Host::new("pkg-rolled-back-configure", &[], false, false);
    fs::write(
        host.dir.join("pkg-rolled-back"),
        "failed=agent 0.2\nrestored=agent 0.1\nstage=health\n",
    )
    .unwrap();
    let r = host.install("configure", false, None);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        r.stderr
            .contains("the package upgrade to agent 0.2 was ROLLED BACK (health)"),
        "{r:#?}"
    );
    assert!(
        !r.calls.iter().any(|c| c.starts_with("systemctl start")),
        "{r:#?}"
    );

    // postrm abort-upgrade after a prepared handover
    let dir = pkg_case("pkg-abort");
    let (_, out, err) = pkg_run(&dir, "", "pkg_handover_prepare >/dev/null; echo rc=$?");
    assert!(out.contains("rc=0"), "{out}{err}");
    let state = fs::read_to_string(dir.join("txn/package-handover")).unwrap();
    let txn = state
        .lines()
        .find_map(|l| l.strip_prefix("txn="))
        .unwrap()
        .to_string();
    let out = Command::new("sh")
        .arg(repo_root().join("deploy/release/pkg/postrm.sh"))
        .arg("abort-upgrade")
        .env("PKG_HANDOVER_FILE", dir.join("txn/package-handover"))
        .env("BIN_DIR", dir.join("bin"))
        .env("ETC_DIR", dir.join("etc"))
        .env("PKG_RESTART_FILE", dir.join("pkg-restart"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("the prepared handover was dropped"));
    assert!(!Path::new(&txn).exists() && !dir.join("txn/package-handover").exists());
    assert!(!dir.join("bin/.northnarrow-agent.nn-prev").exists());
    assert!(
        dir.join("bin/northnarrow-agent").exists(),
        "the running agent's file untouched"
    );
}

/// Named test (lot 2.4c, the line lot FB1 wrote): the end of a successful
/// install or upgrade invites the operator to `nn-admin feedback-report` —
/// on a terminal only, and only when the installed nn-admin knows the verb
/// (an older one never makes the script name it). Every success ending of
/// install.sh says it (the rpm's once, after its %posttrans check).
#[test]
fn the_feedback_line_is_said_on_a_terminal_by_an_nn_admin_that_knows_it() {
    const LINE: &str = "Thank you for trying NorthNarrow! To help us catch false alarms, `sudo nn-admin feedback-report` writes an anonymous report for you to read and share by hand (nothing is ever sent automatically).";
    let f = section("deploy/install.sh", "feedback_line() {", "\n}\n");
    let dir = case_dir("feedback-line");
    let run = |knows: bool, tty: bool| -> String {
        write_exec(
            &dir.join("nn-admin"),
            &format!(
                "[ \"$1 $2\" = 'feedback-report --help' ] && exit {}; exit 2",
                if knows { 0 } else { 2 }
            ),
        );
        let code = format!(
            "BIN_DIR='{}'\n{f}\n}}\nfeedback_line; echo rc=$?",
            dir.display()
        );
        fs::write(dir.join("t.sh"), code).unwrap();
        let mut cmd = if tty {
            let mut c = Command::new("script");
            c.arg("-qec")
                .arg(format!("bash {}", dir.join("t.sh").display()))
                .arg("/dev/null");
            c
        } else {
            let mut c = Command::new("bash");
            c.arg(dir.join("t.sh"));
            c
        };
        let out = cmd
            .stdin(std::process::Stdio::null())
            .output()
            .expect("runs");
        String::from_utf8_lossy(&out.stdout).replace('\r', "")
    };
    let said = run(true, true);
    assert!(said.contains(&format!("{LINE}\nrc=0")), "{said}");
    for (knows, tty) in [(false, true), (true, false), (false, false)] {
        let out = run(knows, tty);
        assert!(!out.contains("Thank you"), "knows={knows} tty={tty}: {out}");
        assert!(out.contains("rc=0"), "{out}");
    }
    // every success ending says it
    let install = read("deploy/install.sh");
    for end in [
        "echo \"install.sh: install complete.\"\nfeedback_line\n",
        "agent_boot entry.\"\n    feedback_line\n",
        "agent_boot entry.\"\n        feedback_line\n",
        "        fi\n        # the rpm's %posttrans says it once its check passed\n        (( DEFER_HEALTH )) || feedback_line\n",
        "    # the rpm's last word on an upgrade it checked\n    feedback_line\n",
    ] {
        assert!(install.contains(end), "{end}");
    }
    assert_eq!(
        install.matches("feedback_line").count(),
        6,
        "the definition and five endings"
    );
}

/// Named test (lot 2.4c, lab round r1 on ext4): the previous set protects
/// the inodes of the files the unpack replaces, and ext4 gives their
/// numbers to the next new files (apt's second dpkg could not write its
/// database). The pre-unpack hook keeps every regular file of the
/// installed package by its inode (`.<name>.nn-keep`; the role binaries
/// by `.nn-prev`) — under /usr only, never through `..`; the commit drops
/// them, a rollback puts each back by its own inode (the restored set's),
/// an abort hook drops them.
#[test]
fn the_package_s_files_are_kept_by_their_inodes_until_the_previous_set_is_gone() {
    use std::os::unix::fs::MetadataExt;
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let dir = pkg_case("pkg-keep");
    // the package's files: under $T (standing for /usr) by the list knob
    fs::write(dir.join("bin/nn-admin"), "old admin").unwrap();
    fs::create_dir_all(dir.join("share")).unwrap();
    fs::write(dir.join("share/install.sh"), "old script").unwrap();
    let t = dir.display().to_string();
    let list = format!(
        "pkg_keep_list() {{ printf '%s\\n' {t}/bin/nn-admin {t}/share/install.sh {t}/bin/northnarrow-agent {t}/share/../etc /etc/passwd {t}/share; }}\n\
         pkg_keep_files_usr() {{ :; }}"
    );
    // the knob: $T stands for /usr in the case's paths
    let prelude = format!(
        "{list}\neval \"$(declare -f pkg_keep_files | sed 's#\\$f == /usr/\\*#$f == $T/*#')\""
    );
    let admin0 = ino(&dir.join("bin/nn-admin"));
    let script0 = ino(&dir.join("share/install.sh"));
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_prepare >/dev/null; echo rc=$?; cat \"$TXN_DIR/keep\"",
    );
    assert!(
        out.contains(&format!("rc=0\n{t}/bin/nn-admin\n{t}/share/install.sh\n")),
        "{out}{err}"
    );
    assert_eq!(ino(&dir.join("bin/.nn-admin.nn-keep")), admin0);
    assert_eq!(ino(&dir.join("share/.install.sh.nn-keep")), script0);
    assert!(
        !dir.join("bin/.northnarrow-agent.nn-keep").exists(),
        "the role binary is its .nn-prev"
    );
    assert!(!dir.join(".etc.nn-keep").exists() && !dir.join("share/.passwd.nn-keep").exists());
    // the unpack replaces them (new inodes); a rollback puts the kept ones back
    for f in ["bin/nn-admin", "share/install.sh"] {
        fs::remove_file(dir.join(f)).unwrap();
        fs::write(dir.join(f), "new").unwrap();
    }
    let txn = fs::read_to_string(dir.join("txn/package-handover")).unwrap();
    let txn = txn
        .lines()
        .find_map(|l| l.strip_prefix("txn="))
        .unwrap()
        .to_string();
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        &format!(
            "TXN_DIR={txn}; TXN_KEEP=$(cat \"$TXN_DIR/keep\"); PKG_HANDOVER=1; new_ver=n; pkg_keep_restore_all; echo rc=$?; \
             pkg_handover_rolled_back start x 2>/dev/null; echo rc2=$?"
        ),
    );
    assert!(out.contains("rc=0\nrc2=0"), "{out}{err}");
    assert_eq!(
        ino(&dir.join("bin/nn-admin")),
        admin0,
        "back by its own inode"
    );
    assert_eq!(ino(&dir.join("share/install.sh")), script0);
    assert!(!dir.join("bin/.nn-admin.nn-keep").exists());
    // the commit drops them
    let dir = pkg_case("pkg-keep-commit");
    fs::write(dir.join("bin/nn-admin"), "old admin").unwrap();
    let t = dir.display().to_string();
    let prelude = format!(
        "pkg_keep_list() {{ echo {t}/bin/nn-admin; }}\neval \"$(declare -f pkg_keep_files | sed 's#\\$f == /usr/\\*#$f == $T/*#')\""
    );
    let (_, out, err) = pkg_run(
        &dir,
        &prelude,
        "pkg_handover_prepare >/dev/null && pkg_links_let_go handover; echo rc=$?",
    );
    assert!(
        out.contains("rc=0") && !dir.join("bin/.nn-admin.nn-keep").exists(),
        "{out}{err}"
    );
    // the source: the commit lets them go (through the one helper of every
    // drop site, the fix round of #674) before the copies go; the rollback
    // puts them back before; a failed link refuses the handover
    let install = read("deploy/install.sh");
    assert!(install.contains(
        "        pkg_links_let_go handover\n        txn_commit\n        pkg_handover_done"
    ));
    assert!(install.contains("    if (( ${PKG_HANDOVER:-0} )); then pkg_handover_rolled_back \"$stage\" \"$reason\"; fi\n    rm -rf \"$TXN_DIR\""));
    assert!(install.contains(
        "        if (( ${PKG_HANDOVER:-0} )) && grep -qxF -- \"$p\" <<< \"$TXN_KEEP\" && pkg_keep_restore \"$p\"; then continue; fi"
    ));
    // the fix round of #674 (P2-A): the package flow's purge path puts the
    // role binaries back by their own inodes too (their links stay until
    // the commit)
    assert!(install.contains(
        "        if (( ${HANDOVER:-0} || ${PKG_HANDOVER:-0} )) && [[ $ph == role ]] && handover_restore_role \"$p\"; then continue; fi"
    ));
    assert!(read("deploy/release/pkg/postrm.sh").contains("rm -f \"${f%/*}/.${f##*/}.nn-keep\""));
}

/// Named test (the fourth re-check of #685, rev5 lab U3 on Ubuntu 24.04
/// and AlmaLinux 9): a package upgrade that failed after the predecessor's
/// release put its kept files back after the restored agent had started;
/// that agent's set protects the inodes in place at its start (the new
/// package's units), so the four moves were refused — signed High against
/// our own installer — and the units stayed the new version's. Every kept
/// file now goes back by its own inode in txn_restore, before the units
/// start; a file that cannot go back fails the restore (said), and nothing
/// moves a kept file once the restored agent runs.
#[test]
fn the_package_s_kept_files_go_back_before_the_restored_agent_starts() {
    use std::os::unix::fs::MetadataExt;
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let dir = pkg_case("pkg-keep-before-start");
    let t = dir.display().to_string();
    fs::create_dir_all(dir.join("units")).unwrap();
    fs::create_dir_all(dir.join("ktxn")).unwrap();
    // the previous package's files, kept by their inodes; the unpack put
    // new ones in place
    let mut kept = Vec::new();
    for f in ["units/northnarrow-agent.service", "units/northnarrow.slice"] {
        let k = dir.join(f.replace('/', "/.") + ".nn-keep");
        fs::write(&k, format!("old {f}")).unwrap();
        fs::write(dir.join(f), format!("new {f}")).unwrap();
        kept.push((f, ino(&k)));
    }
    // (the re-check of #694, N8) a file the new release does not ship: rpm
    // erases it after the configure step, its kept link is that inode still
    for f in ["units/dropped.conf", "units/dropped.timer"] {
        fs::write(dir.join(f), format!("old {f}")).unwrap();
        fs::hard_link(dir.join(f), dir.join(f.replace('/', "/.") + ".nn-keep")).unwrap();
        kept.push((f, ino(&dir.join(f))));
    }
    fs::write(
        dir.join("ktxn/keep"),
        format!("{t}/units/northnarrow-agent.service\n\n{t}/units/northnarrow.slice\n{t}/units/never-kept\n{t}/units/dropped.conf\n"),
    )
    .unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        "",
        "TXN_DIR=$T/ktxn; declare -A failed=(); TXN_KEEP=$(cat \"$T/ktxn/keep\"); pkg_keep_restore_all; echo rc=$?; \
         pkg_keep_restore \"$T/units/dropped.timer\"; echo rc=$?; pkg_keep_restore \"$T/units/never-kept\"; echo rc=$?",
    );
    assert!(out.contains("rc=0\nrc=0\nrc=1"), "{out}{err}");
    assert!(!dir.join("rollback-unplaced").exists(), "{err}");
    for (f, i) in &kept {
        assert_eq!(ino(&dir.join(f)), *i, "{f}: back by its own inode");
        assert!(fs::read_to_string(dir.join(f)).unwrap().starts_with("old "));
        assert!(!dir.join(f.replace('/', "/.") + ".nn-keep").exists(), "{f}");
    }
    // a kept file that cannot go back (here a directory in its place):
    // said, and the restore fails; the others still go back
    fs::write(dir.join("units/.northnarrow.slice.nn-keep"), "old").unwrap();
    fs::remove_file(dir.join("units/northnarrow.slice")).unwrap();
    fs::create_dir_all(dir.join("units/northnarrow.slice/x")).unwrap();
    fs::write(dir.join("units/.northnarrow-agent.service.nn-keep"), "old").unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        "",
        "TXN_DIR=$T/ktxn; declare -A failed=(); TXN_KEEP=$(cat \"$T/ktxn/keep\"); pkg_keep_restore_all; echo rc=$? failed=${!failed[*]}",
    );
    assert!(
        out.contains(&format!("rc=1 failed={t}/units/northnarrow.slice\n")),
        "{out}{err}"
    );
    assert!(
        err.contains(&format!(
            "could not put {t}/units/northnarrow.slice back by its own inode"
        )),
        "{err}"
    );
    // kept apart from a changed copy (the review of #694, P2-A)
    let rec = fs::read_to_string(dir.join("rollback-unplaced")).unwrap();
    assert!(
        rec.starts_with(&format!(
            "{t}/ktxn: could not put {t}/units/northnarrow.slice back"
        )),
        "{rec}"
    );
    assert!(
        !dir.join("units/.northnarrow-agent.service.nn-keep")
            .exists(),
        "{err}"
    );
    // no list: nothing to do
    let (_, out, err) = pkg_run(&dir, "", "TXN_KEEP=; pkg_keep_restore_all; echo rc=$?");
    assert!(out.contains("rc=0"), "{out}{err}");
    // the source: txn_restore puts them back (a failure fails it), the
    // restored agent starts after txn_restore, and the record of the
    // rollback moves nothing
    let restore = shell_fn("deploy/install.sh", "txn_restore");
    // (in each phase of the restore)
    let targets = restore
        .find("        for p in ${TXN_TARGETS[@]+\"${TXN_TARGETS[@]}\"}; do\n")
        .unwrap();
    let call = restore
        .find(
            "        if (( ${PKG_HANDOVER:-0} )); then pkg_keep_restore_all \"$ph\" || bad=1; fi\n",
        )
        .expect("txn_restore puts the kept files back, a failure fails it");
    assert!(targets < call);
    let rollback = shell_fn("deploy/install.sh", "txn_rollback");
    let r = rollback.find("    txn_restore || txn_stuck").unwrap();
    let st = rollback
        .find("        start_units \"${UNITS_TO_RESTART[@]}\"")
        .unwrap();
    let rb = rollback
        .find("then pkg_handover_rolled_back \"$stage\" \"$reason\"; fi")
        .unwrap();
    assert!(r < st && st < rb);
    let said = shell_fn("deploy/install.sh", "pkg_handover_rolled_back");
    let code: String = said
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains("pkg_keep_restore") && !code.contains("mv ") && !code.contains(".nn-keep"),
        "{said}"
    );
}

/// Lot 2.8i: a written rollback.sh, its root check left out, as a command
/// (`bash <file>`: it carries every function of install.sh, past what one
/// `bash -c` argument holds).
fn resume_command(script: &Path) -> Command {
    let text = fs::read_to_string(script).unwrap();
    let file = script.with_extension("test.sh");
    fs::write(&file, text.replace("[[ $EUID != 0 ]]", "false")).unwrap();
    let mut cmd = Command::new("bash");
    cmd.arg(file);
    cmd
}

/// A handover transaction's state as the take-down leaves it for the
/// restore — the previous role binaries kept by their own inodes
/// (`.nn-prev`) and backed up, the new ones in place, the package's
/// previous unit kept by its own inode (`.nn-keep`), the new one in place —
/// as a package's pre-unpack step writes it. The inodes the restore must
/// give back: (agent, watchdog, unit).
fn resume_case(name: &str) -> (PathBuf, PathBuf, [u64; 3]) {
    use std::os::unix::fs::MetadataExt;
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let dir = pkg_case(name);
    let t = dir.display().to_string();
    // the next boot: no pin root
    fs::remove_dir_all(dir.join("bpf/northnarrow")).unwrap();
    for d in ["units", "etc", "run", "state", "stub"] {
        fs::create_dir_all(dir.join(d)).unwrap();
    }
    let txn = dir.join("txn/20261205T000000Z-1");
    fs::create_dir_all(txn.join(format!("backup{t}/bin"))).unwrap();
    let mut kept = [0u64; 3];
    for (i, r) in ["northnarrow-agent", "northnarrow-watchdog"]
        .iter()
        .enumerate()
    {
        let inst = dir.join("bin").join(r);
        fs::copy(&inst, txn.join(format!("backup{t}/bin/{r}"))).unwrap();
        fs::hard_link(&inst, dir.join("bin").join(format!(".{r}.nn-prev"))).unwrap();
        kept[i] = ino(&inst);
        fs::remove_file(&inst).unwrap();
        fs::write(inst, format!("new {r}")).unwrap();
    }
    let unit = dir.join("units/northnarrow-agent.service");
    fs::write(
        dir.join("units/.northnarrow-agent.service.nn-keep"),
        "old unit",
    )
    .unwrap();
    kept[2] = ino(&dir.join("units/.northnarrow-agent.service.nn-keep"));
    fs::write(&unit, "new unit").unwrap();
    // a file of the package no target names
    fs::create_dir_all(dir.join("share")).unwrap();
    fs::write(dir.join("share/.data.nn-keep"), "old data").unwrap();
    fs::write(dir.join("share/data"), "new data").unwrap();
    fs::write(
        txn.join("targets"),
        format!("{t}/bin/northnarrow-agent\n{t}/bin/northnarrow-watchdog\n{t}/units/northnarrow-agent.service\n"),
    )
    .unwrap();
    for f in ["absent", "absent-dirs", "operator-before"] {
        fs::write(txn.join(f), "").unwrap();
    }
    let records = Command::new("bash")
        .arg("-c")
        .arg(format!(
            "{}\nfor r in northnarrow-agent northnarrow-watchdog; do echo \"$(txn_rec_of \"$1$2/bin/$r\") $2/bin/$r\"; done",
            shell_fn("deploy/install.sh", "txn_rec_of")
        ))
        .arg("bash")
        .arg(txn.join("backup"))
        .arg(&t)
        .output()
        .unwrap();
    assert!(records.status.success());
    fs::write(txn.join("records"), records.stdout).unwrap();
    fs::write(txn.join("enabled"), "northnarrow-agent.service\n").unwrap();
    fs::write(
        txn.join("keep"),
        format!("{t}/units/northnarrow-agent.service\n{t}/share/data\n{t}/share/unkept\n"),
    )
    .unwrap();
    // pkg_run's systemctl (rollback.sh carries it): no agent running
    fs::write(dir.join("agent-down"), "").unwrap();
    (dir, txn, kept)
}

/// The shell a rollback writes its rollback.sh in: the transaction's
/// values (`HANDOVER`, `PKG_HANDOVER`), its record read as a package's
/// configure step reads it, the functions a rollback reaches.
fn resume_prelude(txn: &Path, flags: &str) -> String {
    format!(
        "TXN_DIR={}\n{flags}\nUNIT_DIR=$T/units\nRUN_DIR=$T/run\nSTATE_DIR=$T/state\nADMIN_SOCKET=$T/run/admin.sock\n\
         ROLLBACK_MARKER=$T/run/upgrade-rolled-back.json\nROLLBACK_LOCK=$T/run/upgrade-rollback.lock\n\
         HEALTH_TIMEOUT=2\nNN_TS_RE=x\nHEALTH_FAILURE=\nHEALTH_NOTE=\n\
         UNITS_TO_RESTART=()\nnew_ver='agent 0.2'\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n\
         pending_name_left() {{ :; }}\ntxn_record_load || echo load-failed",
        txn.display(),
        block("deploy/install.sh", "rollback_lock"),
        block("deploy/install.sh", "restore_order"),
        shell_fn("deploy/install.sh", "txn_write_resume"),
        shell_fn("deploy/install.sh", "txn_restore"),
        shell_fn("deploy/install.sh", "nn_rollback_resume"),
        shell_fn("deploy/install.sh", "nn_units_masked_at_boot"),
        shell_fn("deploy/install.sh", "write_rollback_marker"),
        shell_fn("deploy/install.sh", "json_str"),
        block("deploy/install.sh", "masked_boot"),
    )
}

/// The written rollback.sh, its root check left out, run in a clean
/// environment (only what it carries: its harness's systemctl and logger).
fn run_resume(dir: &Path, script: &Path) -> (i32, String, String) {
    let text = fs::read_to_string(script).unwrap();
    assert_eq!(text.matches("[[ $EUID != 0 ]]").count(), 1, "{text}");
    let run = script.with_extension("test.sh");
    fs::write(&run, text.replace("[[ $EUID != 0 ]]", "false")).unwrap();
    let out = Command::new("/bin/bash")
        .arg(&run)
        .env_clear()
        .env("T", dir)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", dir.join("stub").display()),
        )
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Named test (lot 2.8i; the fifth re-check of #685, a; the review of
/// #689): the rollback.sh an incomplete rollback leaves carries the
/// handover's values, every helper its restore reaches and the record of
/// every file it restores — never read back from the transaction
/// directory. It is written from the bytes the run holds, never through a
/// link planted at its name, and the digest the run prints is the file's.
/// Run in a clean environment, it takes the gate on our units first,
/// refuses a kept inode changed since the record (nothing
/// placed), and otherwise puts the role binaries and the package's unit
/// back by their own inodes and records the package's rollback where its
/// package manager's next run reads it.
#[test]
fn rollback_sh_puts_a_package_handover_s_files_back_by_their_own_inodes() {
    use std::os::unix::fs::MetadataExt;
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let (dir, txn, kept) = resume_case("rollback-sh-pkg-handover");
    let script = txn.join("rollback.sh");
    std::os::unix::fs::symlink(dir.join("victim"), &script).unwrap();
    fs::write(dir.join("victim"), "victim").unwrap();
    let (_, out, err) = pkg_run(
        &dir,
        &resume_prelude(&txn, "HANDOVER=1\nPKG_HANDOVER=1"),
        "sha=$(txn_write_resume health_check 'the watchdog did not start'); echo rc=$? sha=$sha",
    );
    assert!(
        out.contains("rc=0") && !out.contains("load-failed"),
        "{out}{err}"
    );
    assert_eq!(fs::read_to_string(dir.join("victim")).unwrap(), "victim");
    let meta = fs::symlink_metadata(&script).unwrap();
    assert!(meta.file_type().is_file() && meta.mode() & 0o777 == 0o700);
    let digest = Command::new("sha256sum").arg(&script).output().unwrap();
    let digest = String::from_utf8_lossy(&digest.stdout);
    let digest = digest.split(' ').next().unwrap();
    assert!(out.contains(&format!("sha={digest}\n")), "{out}");
    let text = fs::read_to_string(&script).unwrap();
    assert!(
        text.contains("pkg_keep_restore_all ()"),
        "every helper carried"
    );
    assert!(
        text.contains("\ndeclare -A TXN_REC=("),
        "the record carried"
    );
    assert!(text.starts_with("#!/bin/bash -p\n"), "{}", &text[..40]);
    assert!(text.contains("\nif (( EUID == 0 )); then PATH=/usr/sbin:/usr/bin:/sbin:/bin; fi\n"));
    // the record read once: edited lists are not read again
    fs::write(txn.join("targets"), "/etc/elsewhere\n").unwrap();
    fs::write(txn.join("keep"), "/etc/elsewhere\n").unwrap();
    // a kept inode changed since the record: nothing placed
    let prev = dir.join("bin/.northnarrow-agent.nn-prev");
    let was = fs::read(&prev).unwrap();
    fs::write(&prev, "another build").unwrap();
    let (st, out, err) = run_resume(&dir, &script);
    assert_eq!(st, 1, "{out}{err}");
    assert!(
        err.contains(&format!("{} is not the file backed up as", prev.display())),
        "{err}"
    );
    assert_eq!(
        fs::read_to_string(dir.join("units/northnarrow-agent.service")).unwrap(),
        "new unit"
    );
    assert!(prev.exists());
    assert!(
        dir.join("run/upgrade-rollback.lock").is_dir(),
        "the gate held"
    );
    // the refusal kept for the agent's round, which signs it
    let rec = fs::read_to_string(dir.join("txn/rollback-refused")).unwrap();
    assert!(
        rec.contains(&format!("{} is not the file backed up as", prev.display())),
        "{rec}"
    );
    fs::write(&prev, was).unwrap();
    let (st, out, err) = run_resume(&dir, &script);
    assert_eq!(st, 0, "{out}{err}");
    assert!(
        !err.contains("command not found") && !err.contains("unbound variable"),
        "{err}"
    );
    assert!(out.contains("rolled back to agent 0.1"), "{out}{err}");
    for (i, r) in ["northnarrow-agent", "northnarrow-watchdog"]
        .iter()
        .enumerate()
    {
        let p = dir.join("bin").join(r);
        assert_eq!(ino(&p), kept[i], "{r}: back by its own inode");
        assert_eq!(fs::read_to_string(&p).unwrap(), format!("old {r}"));
        assert!(!dir.join("bin").join(format!(".{r}.nn-prev")).exists());
    }
    let unit = dir.join("units/northnarrow-agent.service");
    assert_eq!(
        ino(&unit),
        kept[2],
        "the package's unit back by its own inode"
    );
    assert_eq!(fs::read_to_string(&unit).unwrap(), "old unit");
    assert_eq!(
        fs::read_to_string(dir.join("share/data")).unwrap(),
        "old data"
    );
    let rolled = fs::read_to_string(dir.join("txn/package-rolled-back")).unwrap();
    assert!(
        rolled.contains("failed=agent 0.2") && rolled.contains("restored=agent 0.1"),
        "{rolled}"
    );
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(
        calls.contains("systemctl enable northnarrow-agent.service\n"),
        "{calls}"
    );
    assert!(
        !dir.join("run/upgrade-rollback.lock").exists(),
        "the gate gone"
    );
}

/// `bash` running the restore's blocks in `dir`: `before`, then the targets
/// backed up (`txn_backup`, from the installed files) — regular files, a
/// link and one the upgrade creates —, then the upgrade's new files in
/// place, then `tamper` (`$B` is the backup tree), then `cmd`.
fn restore_run(dir: &Path, before: &str, tamper: &str, cmd: &str) -> (String, String) {
    let script = format!(
        "set -uo pipefail\nT=$1\nNN_SELF=install.sh\nTXN_DIR=$T/txn\nETC_DIR=$T/etc\nBIN_DIR=$T/bin\nSTATE_DIR=$T/state\n\
         RUN_DIR=$T/run\nROLLBACK_LOCK=$RUN_DIR/upgrade-rollback.lock\nHANDOVER=0\nPKG_HANDOVER=0\nTXN_KEEP=\n\
         pending_name_left() {{ :; }}\n\
         txn_targets() {{ printf '%s\\n' \"$T/bin/nn-admin\" \"$T/bin/northnarrow-agent\" \"$T/units/northnarrow-agent.service\" \
         \"$T/etc/m.json\" \"$T/units/link.conf\" \"$T/units/created.conf\"; }}\n\
         {}\n{}\n{}\n{}\n{}\n\
         mkdir -p \"$TXN_DIR\" \"$T/bin\" \"$T/etc\" \"$T/units\" \"$T/emptydir\"\n\
         for f in bin/nn-admin bin/northnarrow-agent units/northnarrow-agent.service etc/m.json; do echo \"old $f\" > \"$T/$f\"; done\n\
         chmod 0755 \"$T/bin/nn-admin\"; ln -s /dev/null \"$T/units/link.conf\"; echo keep > \"$T/etc/elsewhere\"\n\
         {before}\ntxn_backup || echo backup-failed\nunset -f cp\n\
         for f in bin/nn-admin bin/northnarrow-agent units/northnarrow-agent.service etc/m.json units/created.conf; do echo \"new $f\" > \"$T/$f\"; done\n\
         ln -sfn /tmp/new \"$T/units/link.conf\"\nB=$TXN_DIR/backup$T\n{tamper}\n{cmd}\n",
        block("deploy/install.sh", "fsync_paths"),
        block("deploy/install.sh", "rollback_lock"),
        block("deploy/install.sh", "restore_order"),
        shell_fn("deploy/install.sh", "txn_backup"),
        shell_fn("deploy/install.sh", "txn_restore"),
    );
    let out = Command::new("timeout")
        .args(["60", "bash", "-c", &script, "bash"])
        .arg(dir)
        .output()
        .unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Named test (the re-check of #689, NEW-2; PROBE-T, PROBE-M): the restore
/// takes only bytes from the transaction directory, which nothing
/// protects. What it restores is recorded in memory at the backup from the
/// installed files: a copy changed since — its bytes, its mode — or one
/// that is no longer a regular file (a FIFO is never opened, a link never
/// followed), or the backup tree swapped for a link, is refused before
/// anything is placed; a file planted where the upgrade created one, a
/// link retargeted and the lists edited on disk change nothing; a copy
/// changed between the check and its rename is caught after it.
#[test]
fn the_restore_places_only_what_the_backup_recorded() {
    // a copy written to as it is made: the record is the installed file's
    let racing = "cp() { command cp \"$@\" || return; d=${@: -1}; \
                  if [ -L \"$d\" ]; then ln -sfn /etc/shadow \"$d\"; elif [ -n \"${RACE_FILES:-}\" ]; then echo planted >> \"$d\"; fi; }";
    for (case, tamper, ok) in [
        ("none", "", true),
        ("racing", "", false),
        ("racing-link", "", true),
        ("copy", "echo planted >> \"$B/bin/nn-admin\"", false),
        ("mode", "chmod 0700 \"$B/bin/nn-admin\"", false),
        (
            "fifo",
            "rm -f \"$B/bin/nn-admin\"; mkfifo \"$B/bin/nn-admin\"",
            false,
        ),
        (
            "link",
            "cp \"$B/bin/nn-admin\" \"$T/same\"; ln -sfn \"$T/same\" \"$B/bin/nn-admin\"",
            false,
        ),
        // a target of mode 0777: its copy swapped for a link (a link's own mode) is still refused
        (
            "link-0777",
            "cp \"$B/bin/nn-admin\" \"$T/same\"; ln -sfn \"$T/same\" \"$B/bin/nn-admin\"",
            false,
        ),
        // a chown of the copy (as root; here stat reports another owner)
        (
            "owner",
            "stat() { if [ \"${@: -1}\" = \"$B/bin/nn-admin\" ]; then command stat \"$@\" | sed -E 's/ [0-9]+ [0-9]+$/ 4242 4242/'; else command stat \"$@\"; fi; }",
            false,
        ),
        (
            "tree",
            "cp -a \"$TXN_DIR/backup\" \"$T/other\"; echo x >> \"$T/other$T/etc/m.json\"; \
             rm -rf \"$TXN_DIR/backup\"; ln -s \"$T/other\" \"$TXN_DIR/backup\"",
            false,
        ),
        ("absent", "echo planted > \"$B/units/created.conf\"", true),
        (
            "retarget",
            "ln -sfn /etc/shadow \"$B/units/link.conf\"",
            true,
        ),
        (
            "lists",
            "mkdir -p \"$B/etc\"; echo planted > \"$B/etc/elsewhere\"; echo \"$T/etc/elsewhere\" >> \"$TXN_DIR/targets\"; \
             : > \"$TXN_DIR/records\"; : > \"$TXN_DIR/absent\"; echo \"$T/emptydir\" > \"$TXN_DIR/absent-dirs\"",
            true,
        ),
        (
            "placed",
            ": > \"$TXN_DIR/records\"; cp() { command cp \"$@\" && echo planted >> \"${@: -1}\"; }",
            false,
        ),
        (
            "xattr",
            "python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], \"user.nn\", b\"planted\")' \"$B/bin/nn-admin\" && echo xattr-set",
            true,
        ),
        // the re-check 2 of #689 (PROBE-M2): a copy's mode changed between
        // the check and its copy is placed, then caught by the final check
        // of the whole record
        (
            "mode-placed",
            "cp() { if [[ ${@: -1} == *nn-admin.nn-rollback ]]; then chmod 4777 \"${@: -2:1}\"; fi; command cp \"$@\"; }",
            false,
        ),
        // (PROBE-PREV): a `.nn-prev` beside a target that is no role
        // binary is never taken — neither its inode nor its attributes
        (
            "prev-other",
            "HANDOVER=1\ncp -a \"$B/bin/nn-admin\" \"$T/bin/.nn-admin.nn-prev\"\n\
             python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], \"user.nn\", b\"planted\")' \"$T/bin/.nn-admin.nn-prev\"",
            true,
        ),
        // and a `.nn-keep` beside a target that is none of the package's
        // kept files
        // and one that is not even the recorded file: ignored, never refused
        (
            "prev-junk",
            "HANDOVER=1\necho junk > \"$T/bin/.nn-admin.nn-prev\"",
            true,
        ),
        (
            "keep-junk",
            "PKG_HANDOVER=1\necho junk > \"$T/bin/.nn-admin.nn-keep\"",
            true,
        ),
        (
            "keep-other",
            "PKG_HANDOVER=1\ncp -a \"$B/bin/nn-admin\" \"$T/bin/.nn-admin.nn-keep\"\n\
             python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], \"user.nn\", b\"planted\")' \"$T/bin/.nn-admin.nn-keep\"",
            true,
        ),
        // (PROBE-SUMS) a package's configure step reads the record its
        // pre-unpack hook wrote: a copy changed between the two hooks is
        // refused, nothing placed
        (
            "between-hooks",
            "echo planted >> \"$B/etc/m.json\"; unset TXN_REC TXN_LINK TXN_TARGETS; PKG_HANDOVER=1; txn_record_load",
            false,
        ),
        // the last check covers the role binaries and the package's kept
        // files (K8; the review's P3-3)
        (
            "role-placed",
            "cp() { if [[ ${@: -1} == *northnarrow-agent.nn-rollback ]]; then echo planted >> \"${@: -2:1}\"; fi; command cp \"$@\"; }",
            false,
        ),
        (
            "keep-placed",
            "PKG_HANDOVER=1 TXN_KEEP=$T/etc/kept; echo old > \"$T/etc/.kept.nn-keep\"; echo new > \"$T/etc/kept\"\n\
             TXN_REC[$TXN_KEEP]=$(txn_rec_of \"$T/etc/.kept.nn-keep\")\n\
             mv() { if [[ ${@: -2:1} == *.kept.nn-keep ]]; then echo planted >> \"${@: -2:1}\"; fi; command mv \"$@\"; }",
            false,
        ),
    ] {
        let dir = case_dir(&format!("restore-record-{case}"));
        let before = match case {
            "racing" => format!("RACE_FILES=1\n{racing}"),
            "racing-link" => racing.to_string(),
            "link-0777" => "chmod 0777 \"$T/bin/nn-admin\"".to_string(),
            "prev-other" | "keep-other" | "prev-junk" | "keep-junk" | "between-hooks"
            | "keep-placed" => [
                "handover_prev_of",
                "handover_restore_role",
                "pkg_keep_of",
                "pkg_keep_restore",
                "pkg_keep_restore_all",
            ]
            .map(|f| shell_fn("deploy/install.sh", f))
            .join("\n"),
            _ => String::new(),
        };
        let (out, err) = restore_run(
            &dir,
            &before,
            tamper,
            "txn_restore; echo rc=$?\npython3 -I -c 'import os, sys; print(\"xattrs\", os.listxattr(sys.argv[1]))' \"$T/bin/nn-admin\"",
        );
        let read = |f: &str| fs::read_to_string(dir.join(f)).unwrap_or_default();
        assert!(!out.contains("backup-failed"), "{case}: {out}{err}");
        assert_eq!(out.contains("rc=0"), ok, "{case}: {out}{err}");
        assert!(!err.contains("bad array subscript"), "{case}: {err}");
        assert_eq!(read("etc/elsewhere"), "keep\n", "{case}");
        assert_eq!(
            out.contains("xattr-set"),
            case == "xattr",
            "{case}: {out}{err}"
        );
        assert!(
            !out.contains("user.nn"),
            "{case}: the copy's attributes: {out}"
        );
        assert!(dir.join("emptydir").is_dir(), "{case}");
        // (the re-check 2 of #689, N3-1) a refusal is kept for the agent's
        // round, which signs it: the transaction and what it found
        assert_eq!(dir.join("rollback-refused").exists(), !ok, "{case}: {err}");
        if !ok {
            let rec = read("rollback-refused");
            assert!(
                rec.starts_with(&format!("{}/txn: ", dir.display()))
                    && (rec.contains("is not the file backed up as")
                        || rec.contains("a restored file is not the one backed up: ")),
                "{case}: {rec}"
            );
        }
        if ["prev-other", "keep-other", "prev-junk", "keep-junk"].contains(&case) {
            assert!(
                dir.join(format!("bin/.nn-admin.nn-{}", &case[..4]))
                    .exists(),
                "{out}{err}"
            );
        }
        if ok {
            for f in ["bin/nn-admin", "bin/northnarrow-agent", "etc/m.json"] {
                assert_eq!(read(f), format!("old {f}\n"), "{case}: {f}");
            }
            assert!(!dir.join("units/created.conf").exists(), "{case}");
            assert_eq!(
                fs::read_link(dir.join("units/link.conf")).unwrap(),
                Path::new("/dev/null"),
                "{case}"
            );
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("bin/nn-admin"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o755, "{case}");
        } else if let Some(f) = match case {
            "placed" | "mode-placed" => Some("bin/nn-admin"),
            "role-placed" => Some("bin/northnarrow-agent"),
            "keep-placed" => Some("etc/kept"),
            _ => None,
        } {
            assert!(
                err.contains(&format!(
                    "a restored file is not the one backed up: {}/{f}",
                    dir.display()
                )),
                "{case}: {err}"
            );
        } else {
            assert!(
                err.contains(&format!(
                    "is not the file backed up as {}/bin/nn-admin",
                    dir.display()
                )) || err.contains(&format!(
                    "is not the file backed up as {}/etc/m.json",
                    dir.display()
                )),
                "{case}: {err}"
            );
            // nothing placed
            for f in [
                "bin/nn-admin",
                "bin/northnarrow-agent",
                "etc/m.json",
                "units/created.conf",
            ] {
                assert_eq!(read(f), format!("new {f}\n"), "{case}: {f}");
            }
        }
    }
}

/// Named test (the review of #694, P2-A; PROBE-ENOSPC): a file the
/// restore cannot place — its copy not written (no space), its rename
/// refused (EPERM, a read-only file system), a kept inode that cannot go
/// back — is a failure, said and kept in a record of its own
/// (`rollback-unplaced`), never as a copy changed since the backup. A FIFO
/// planted at the record's path delays a refusal, never blocks it (K1).
#[test]
fn a_file_the_restore_cannot_place_is_never_a_changed_copy() {
    let keep_fns = [
        "handover_prev_of",
        "handover_restore_role",
        "pkg_keep_of",
        "pkg_keep_restore",
        "pkg_keep_restore_all",
    ]
    .map(|f| shell_fn("deploy/install.sh", f))
    .join("\n");
    for (case, before, tamper, what) in [
        (
            "cp",
            String::new(),
            "cp() { if [[ ${@: -1} == *nn-admin.nn-rollback ]]; then echo 'No space left on device' >&2; return 1; fi; command cp \"$@\"; }",
            "bin/nn-admin",
        ),
        (
            "mv",
            String::new(),
            "mv() { if [[ ${@: -1} == */bin/nn-admin ]]; then echo 'Operation not permitted' >&2; return 1; fi; command mv \"$@\"; }",
            "bin/nn-admin",
        ),
        (
            "keep",
            keep_fns,
            "PKG_HANDOVER=1 TXN_KEEP=$T/etc/kept; echo old > \"$T/etc/.kept.nn-keep\"; mkdir -p \"$T/etc/kept/x\"\n\
             TXN_REC[$TXN_KEEP]=$(txn_rec_of \"$T/etc/.kept.nn-keep\")",
            "etc/kept",
        ),
    ] {
        let dir = case_dir(&format!("restore-unplaced-{case}"));
        let d = dir.display();
        let (out, err) = restore_run(&dir, &before, tamper, "txn_restore; echo rc=$?");
        assert!(out.contains("rc=1"), "{case}: {out}{err}");
        assert!(!dir.join("rollback-refused").exists(), "{case}: {err}");
        let rec = fs::read_to_string(dir.join("rollback-unplaced")).unwrap_or_default();
        assert!(
            rec.starts_with(&format!("{d}/txn: could not "))
                && rec.contains(&format!(" {d}/{what} ")),
            "{case}: {rec}{err}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("etc/m.json")).unwrap(),
            "old etc/m.json\n",
            "{case}: the rest is back"
        );
    }
    let dir = case_dir("restore-record-fifo");
    let (out, err) = restore_run(
        &dir,
        "mkfifo \"$T/rollback-refused\"",
        "echo planted >> \"$B/bin/nn-admin\"",
        "txn_restore; echo rc=$?",
    );
    assert!(
        out.contains("rc=1") && err.contains("is not the file backed up as"),
        "{out}{err}"
    );
}

/// The record a refused rollback leaves is where the agent's round looks
/// (`ROLLBACK_REFUSED_PATH`, and `ROLLBACK_UNPLACED_PATH` for a file it
/// could not place): beside the transactions of install.sh.
#[test]
fn a_refused_rollback_s_record_is_where_the_agent_looks() {
    let install = read("deploy/install.sh");
    let rollback = read("crates/nn-linux/src/upgrade_rollback.rs");
    for name in ["REFUSED", "UNPLACED"] {
        assert!(rollback.contains(&format!(
            "pub const ROLLBACK_{name}_PATH: &str = \"/var/lib/northnarrow-upgrade/rollback-{}\";",
            name.to_lowercase()
        )));
    }
    assert!(
        install.contains("\nUPGRADE_TXN_ROOT=${UPGRADE_TXN_ROOT:-/var/lib/northnarrow-upgrade}\n")
    );
    assert!(install.contains("tee -a -- \"${TXN_DIR%/*}/${2:-rollback-refused}\""));
    assert_eq!(
        install
            .matches("TXN_DIR=\"$UPGRADE_TXN_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-$$\"")
            .count(),
        2
    );
}

/// Named test (the re-check of #689, F3 and its mutant R08): the restore
/// puts every other file back first (nn-admin, the install manifest), then
/// the role binaries, then the agent's unit, then the watchdog's — each
/// copy on disk before its rename. Cut anywhere (a power loss), the next
/// boot finds an install manifest that does not name the binaries beside
/// it (the agent refuses, signed) or a whole version.
#[test]
fn the_restore_puts_the_role_binaries_back_after_every_other_file_on_disk() {
    let phase = block("deploy/install.sh", "restore_order");
    let of = |p: &str| {
        let out = Command::new("bash")
            .arg("-c")
            .arg(format!("BIN_DIR=/b\n{phase}\ntxn_restore_phase \"$1\""))
            .arg("bash")
            .arg(p)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    for (p, want) in [
        ("/b/northnarrow-agent", "role"),
        ("/b/northnarrow-watchdog", "role"),
        ("/b/nn-admin", "other"),
        ("/u/northnarrow-agent.service", "agent-unit"),
        (
            "/usr/lib/systemd/system/northnarrow-watchdog.service",
            "watchdog-unit",
        ),
        ("/u/northnarrow-watchdog-failed.service", "other"),
        ("/d/northnarrow-agent.service.d/20-cow-guard.conf", "other"),
        ("/e/install-manifest.json", "other"),
    ] {
        assert_eq!(of(p), want, "{p}");
    }
    let dir = case_dir("restore-on-disk");
    fs::create_dir_all(dir.join("stub")).unwrap();
    write_exec(
        &dir.join("stub/sync"),
        &format!("echo \"sync $*\" >> \"{}/log\"", dir.display()),
    );
    let (out, err) = restore_run(
        &dir,
        "",
        "PATH=$T/stub:$PATH\nmv() { echo \"mv ${@: -1}\" >> \"$T/log\"; command mv \"$@\"; }\n\
         rm() { echo \"rm ${@: -1}\" >> \"$T/log\"; command rm \"$@\"; }",
        "txn_restore; echo rc=$?",
    );
    assert!(out.contains("rc=0"), "{out}{err}");
    let log = fs::read_to_string(dir.join("log")).unwrap();
    let t = dir.display().to_string();
    let at = |needle: &str| {
        log.lines()
            .position(|l| {
                l == needle
                    || (needle.starts_with("sync")
                        && l.starts_with("sync")
                        && l.split(' ').any(|w| w == &needle[5..]))
            })
            .unwrap_or_else(|| panic!("{needle}:\n{log}"))
    };
    for f in [
        "bin/nn-admin",
        "etc/m.json",
        "bin/northnarrow-agent",
        "units/northnarrow-agent.service",
    ] {
        assert!(
            at(&format!("sync {t}/{f}.nn-rollback")) < at(&format!("mv {t}/{f}")),
            "{f}: on disk before its rename:\n{log}"
        );
    }
    assert!(at(&format!("mv {t}/etc/m.json")) < at(&format!("mv {t}/bin/northnarrow-agent")));
    // (the re-check 2 of #689, PROBE-ORDER) what the upgrade created goes
    // after its phase's renames: a cut before them leaves the new version whole
    let made = at(&format!("rm {t}/units/created.conf"));
    for f in ["bin/nn-admin", "etc/m.json", "units/link.conf"] {
        assert!(at(&format!("mv {t}/{f}")) < made, "{f}:\n{log}");
    }
    assert!(made < at(&format!("mv {t}/bin/northnarrow-agent")), "{log}");
    assert!(
        at(&format!("mv {t}/bin/northnarrow-agent"))
            < at(&format!("mv {t}/units/northnarrow-agent.service"))
    );
}

/// `bash` running the rollback_lock block in `dir` (RUN_DIR `$T/run`),
/// after `setup`, then `cmd`.
fn lock_run(dir: &Path, setup: &str, cmd: &str) -> (String, String) {
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!(
            "set -uo pipefail\nT=$1\nNN_SELF=install.sh\nRUN_DIR=$T/run\nROLLBACK_LOCK=$RUN_DIR/upgrade-rollback.lock\n{}\n{setup}\n{cmd}\n",
            block("deploy/install.sh", "rollback_lock")
        ))
        .arg("bash")
        .arg(dir)
        .output()
        .unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Named test (the adversarial pass of the gate, rows 3 and 4): the gate is
/// made fail-closed — whatever is at its path (a file, a dangling link that
/// would open it, a link to a directory elsewhere) goes first, an empty
/// directory of its own takes it; one that cannot be made is said (the
/// take-down stops there) — and goes with `rmdir`, never recursively: one
/// someone filled stays, said.
#[test]
fn the_rollback_s_gate_is_made_fail_closed_and_removed_never_recursively() {
    let made = "txn_lock; echo rc=$?; [ -d \"$ROLLBACK_LOCK\" ] && [ ! -L \"$ROLLBACK_LOCK\" ] && echo own-dir";
    for (case, setup, ok) in [
        ("none", "", true),
        (
            "file",
            "mkdir -p \"$RUN_DIR\"; : > \"$ROLLBACK_LOCK\"",
            true,
        ),
        (
            "dangling",
            "mkdir -p \"$RUN_DIR\"; ln -s \"$T/gone\" \"$ROLLBACK_LOCK\"",
            true,
        ),
        (
            "elsewhere",
            "mkdir -p \"$RUN_DIR\" \"$T/elsewhere\"; ln -s \"$T/elsewhere\" \"$ROLLBACK_LOCK\"",
            true,
        ),
        (
            "read-only",
            "mkdir -p \"$RUN_DIR\"; chmod 0555 \"$RUN_DIR\"",
            false,
        ),
    ] {
        let dir = case_dir(&format!("gate-make-{case}"));
        let (out, err) = lock_run(&dir, setup, made);
        let _ = Command::new("chmod")
            .arg("0755")
            .arg(dir.join("run"))
            .status();
        assert_eq!(out.contains("rc=0"), ok, "{case}: {out}{err}");
        assert_eq!(out.contains("own-dir"), ok, "{case}: {out}{err}");
        if !ok {
            assert!(
                err.contains("could not be made: nothing is taken down"),
                "{err}"
            );
        }
        assert!(!dir.join("gone").exists());
    }
    let gone = "txn_unlock; echo rc=$?; [ -e \"$ROLLBACK_LOCK\" ] || [ -L \"$ROLLBACK_LOCK\" ] || echo gone";
    for (case, setup, ok) in [
        ("none", "", true),
        ("empty", "mkdir -p \"$ROLLBACK_LOCK\"", true),
        (
            "file",
            "mkdir -p \"$RUN_DIR\"; : > \"$ROLLBACK_LOCK\"",
            true,
        ),
        (
            "filled",
            "mkdir -p \"$ROLLBACK_LOCK\"; echo x > \"$ROLLBACK_LOCK/kept\"",
            false,
        ),
    ] {
        let dir = case_dir(&format!("gate-drop-{case}"));
        let (out, err) = lock_run(&dir, setup, gone);
        assert_eq!(out.contains("rc=0"), ok, "{case}: {out}{err}");
        assert_eq!(out.contains("gone"), ok, "{case}: {out}{err}");
        if !ok {
            assert!(err.contains("could not be removed"), "{err}");
            assert!(dir.join("run/upgrade-rollback.lock/kept").exists());
        }
    }
}

/// Named test (the adversarial pass of the gate, row 2): a rollback that
/// stops at exit 4 never leaves the gate beside a running new agent (its
/// restarts would fail until the next boot); with the agent down the gate
/// stays (the files may be neither version's). The digest of the
/// rollback.sh it wrote is said and logged.
#[test]
fn an_incomplete_rollback_never_leaves_the_gate_beside_a_running_agent() {
    for up in [true, false] {
        let dir = case_dir(&format!("stuck-gate-{up}"));
        if up {
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("agent-up"), "").unwrap();
        }
        let (out, err) = lock_run(
            &dir,
            &format!(
                "TXN_DIR=$T/txn\nold_ver=a\nnew_ver=b\nmkdir -p \"$ROLLBACK_LOCK\"\n\
                 txn_write_resume() {{ echo 0123abcd; }}\nmasked_boot_help() {{ echo \"$1\"; }}\n\
                 logger() {{ echo \"$*\" >> \"$T/logged\"; }}\n\
                 systemctl() {{ [ \"$1\" = is-active ] && [ \"${{@: -1}}\" = northnarrow-agent.service ] && [ -e \"$T/agent-up\" ]; }}\n{}",
                shell_fn("deploy/install.sh", "txn_stuck")
            ),
            "(txn_stuck start x why); echo rc=$?",
        );
        assert!(out.contains("rc=4"), "{out}{err}");
        assert_eq!(
            dir.join("run/upgrade-rollback.lock").exists(),
            !up,
            "{out}{err}"
        );
        assert!(
            err.contains("is 0123abcd, then run: sudo bash -p "),
            "{err}"
        );
        assert!(
            fs::read_to_string(dir.join("logged"))
                .unwrap()
                .contains("(sha256 0123abcd)"),
            "{err}"
        );
    }
}

/// Named test (the adversarial pass of the gate, rows 2 and 16): an
/// upgrade finds an earlier rollback's gate left in this boot (a run
/// killed, or ended at exit 4) beside a running agent, says it and removes
/// it — or, when it cannot (someone filled it), stops before anything is
/// backed up. With no agent running (the re-check 2 of #689, N3-6) a
/// rollback may still hold it: refused, the gate kept.
#[test]
fn an_upgrade_removes_an_earlier_rollback_s_gate_or_stops() {
    for (case, setup, removed) in [
        ("none", "", false),
        ("empty", "mkdir -p \"$ROLLBACK_LOCK\"", true),
        (
            "file",
            "mkdir -p \"$RUN_DIR\"; : > \"$ROLLBACK_LOCK\"",
            true,
        ),
        ("filled", "mkdir -p \"$ROLLBACK_LOCK/x\"", false),
        ("live", "mkdir -p \"$ROLLBACK_LOCK\"", false),
    ] {
        let dir = case_dir(&format!("begin-gate-{case}"));
        fs::create_dir_all(&dir).unwrap();
        if case != "live" {
            fs::write(dir.join("agent-up"), "").unwrap();
        }
        let (out, err) = lock_run(
            &dir,
            &format!(
                "ETC_DIR=$T/etc\nBIN_DIR=$T/bin\nUPGRADE_TXN_ROOT=$T/txn\n\
                 systemctl() {{ [ \"$1\" = is-active ] && [ \"${{@: -1}}\" = northnarrow-agent.service ] && [ -e \"$T/agent-up\" ]; }}\n\
                 logger() {{ :; }}\ninstall() {{ mkdir -p \"${{@: -1}}\"; }}\n\
                 txn_backup() {{ return 1; }}\n{setup}\n{}",
                shell_fn("deploy/install.sh", "txn_begin")
            ),
            "rc=0; (txn_begin) || rc=$?; echo rc=$rc",
        );
        assert!(out.contains("rc=1"), "{case}: {out}{err}");
        assert_eq!(err.contains("was removed"), removed, "{case}: {err}");
        if case == "live" {
            assert!(err.contains("a rollback may be in progress"), "{err}");
            assert!(
                !err.contains("could not be backed up"),
                "stopped first: {err}"
            );
            assert!(dir.join("run/upgrade-rollback.lock").is_dir(), "kept");
        } else if case == "filled" {
            assert!(err.contains("could not be removed"), "{err}");
            assert!(
                !err.contains("could not be backed up"),
                "stopped first: {err}"
            );
        } else {
            assert!(err.contains("could not be backed up"), "{case}: {err}");
            assert!(!dir.join("run/upgrade-rollback.lock").exists(), "{case}");
        }
    }
}

/// Named test (the re-check 2 of #689, M1–M4): a gate that cannot be made
/// stops each take-down before it begins — the window command before
/// `window-stop`, the tree path before the units' stop, the handover's
/// before the new agent's exit, rollback.sh before the restore.
#[test]
fn a_gate_that_cannot_be_made_stops_every_take_down() {
    let admin = "case $1 in window-run) while [ \"$1\" != -- ]; do shift; done; shift; exec \"$@\" ;; \
                 window-stop) echo window-stop >> \"$T/calls\" ;; esac";
    let resume =
        shell_fn("deploy/install.sh", "nn_rollback_resume").replace("[[ $EUID != 0 ]]", "false");
    for (case, setup, cmd) in [
        (
            "window-command",
            format!(
                "GRANT_KEY=$T/key\nNN_WINDOW_INHERITED=0\nWINDOW_PATH=\nnn_admin_knows() {{ :; }}\n\
                 under_our_scriptlet() {{ false; }}\nscript_is_packaged() {{ false; }}\nnn_record_window() {{ :; }}\n\
                 txn_lost_count_refusal() {{ false; }}\nnn_unit_has_procs() {{ false; }}\nrm_pin_root() {{ :; }}\n{}",
                shell_fn("deploy/install.sh", "txn_new_window")
            ),
            "txn_new_window",
        ),
        (
            "tree",
            format!(
                "WINDOW_PATH=\nsystemctl() {{ false; }}\nread_own_prog_ids() {{ echo 17; }}\n\
                 nn_unit_has_procs() {{ :; }}\nstop_nn_unit() {{ c stop \"$1\"; }}\nstop_nn_units() {{ c stop; }}\n\
                 purge_pin_root() {{ c purge; }}\nwait_own_programs_unloaded() {{ c wait; }}\n{}\n{}",
                shell_fn("deploy/install.sh", "txn_units_quiet"),
                shell_fn("deploy/install.sh", "txn_take_down_new")
            ),
            "txn_take_down_new",
        ),
        (
            "handover",
            format!(
                "mkdir -p \"$BPFFS_ROOT-handover\"\nhandover_dir() {{ echo \"$BPFFS_ROOT-handover\"; }}\n\
                 handover_read_state() {{ echo 'kept 7'; }}\nhandover_wait_exit() {{ c exit-wait; }}\n\
                 handover_empty_root() {{ c empty; }}\nsystemctl() {{ false; }}\n{}",
                shell_fn("deploy/install.sh", "handover_take_down")
            ),
            "handover_take_down",
        ),
        (
            "rollback-sh",
            format!(
                "UNITS_TO_RESTART=()\nsystemctl() {{ false; }}\ntxn_restore() {{ c restore; }}\n{resume}"
            ),
            "nn_rollback_resume health_check why 'agent 0.2' 'agent 0.1'",
        ),
    ] {
        let dir = case_dir(&format!("gate-unmade-{case}"));
        fs::create_dir_all(dir.join("bin")).unwrap();
        write_exec(&dir.join("bin/nn-admin"), admin);
        let (out, err) = lock_run(
            &dir,
            &format!(
                "export T\nBIN_DIR=$T/bin\nBPFFS_ROOT=$T/pins\nc() {{ echo \"$*\" >> \"$T/calls\"; }}\n{setup}\n\
                 mkdir -p \"$RUN_DIR\"; chmod 0555 \"$RUN_DIR\""
            ),
            &format!("{cmd}; echo rc=$?"),
        );
        let _ = Command::new("chmod")
            .arg("0755")
            .arg(dir.join("run"))
            .status();
        assert!(!out.contains("rc=0"), "{case}: {out}{err}");
        assert!(
            err.contains("could not be made: nothing is taken down"),
            "{case}: {err}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("calls")).unwrap_or_default(),
            "",
            "{case}: nothing taken down: {out}{err}"
        );
    }
}

/// Named test (the re-check 2 of #689, M5): an uninstall leaves no
/// rollback's gate in this boot, whatever is at its path — the run
/// directory goes whole — so a reinstall's units start.
#[test]
fn an_uninstall_leaves_no_rollback_gate_whatever_is_at_its_path() {
    let body = section(
        "deploy/uninstall.sh",
        "# Tappa 9.5.1 control-surface baits",
        "# Lot 302: the deny self-test",
    );
    for (case, setup) in [
        ("empty", "mkdir -p \"$RUN_DIR/upgrade-rollback.lock\""),
        (
            "file",
            "mkdir -p \"$RUN_DIR\"; : > \"$RUN_DIR/upgrade-rollback.lock\"",
        ),
        ("filled", "mkdir -p \"$RUN_DIR/upgrade-rollback.lock/x\""),
    ] {
        let dir = case_dir(&format!("uninstall-gate-{case}"));
        let out = Command::new("bash")
            .arg("-c")
            .arg(format!(
                "set -uo pipefail\nT=$1\nETC_DIR=$T/etc\nSTATE_DIR=$T/state\nRUN_DIR=$T/run\nlog() {{ :; }}\n{setup}\n{body}\necho done"
            ))
            .arg("bash")
            .arg(&dir)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("done"),
            "{case}: {out:?}"
        );
        assert!(!dir.join("run").exists(), "{case}: {out:?}");
    }
}

/// Named test (the re-check 2 of #689, PE-1; the lab of alma9, systemd
/// 252): an upgrade from an installed watchdog that restarts forever holds
/// the rollback's gate from before the units' stop until the new units are
/// loaded — the agent the loop pulls in after `window-stop` does not start
/// (its gated start's check, seen once in the unit's cgroup, is no unit that
/// did not stop), the upgrade completes — and a stop that does not end puts back nothing
/// it never switched (the files keep their inodes; no restore under a
/// running agent).
#[test]
fn an_upgrade_from_a_watchdog_restarting_forever_holds_the_gate_over_its_stop() {
    use std::os::unix::fs::MetadataExt;
    for case in ["looping", "blip", "stop-refused"] {
        let lab = tree_lab(&format!("forward-gate-{case}"), true, NEW);
        let files = [
            "bin/nn-admin",
            "bin/northnarrow-agent",
            "units/northnarrow-agent.service",
        ];
        let inodes = || {
            files
                .map(|f| fs::metadata(lab.root.join(f)).unwrap().ino())
                .to_vec()
        };
        let before = inodes();
        if case != "stop-refused" {
            fs::write(lab.root.join("state.northnarrow-watchdog"), "activating\n").unwrap();
            fs::write(lab.root.join("restart-loop"), "").unwrap();
            fs::write(lab.root.join("watchdog-looping"), "").unwrap();
            if case == "blip" {
                fs::write(lab.root.join("gated-blip"), "").unwrap();
            }
        } else {
            fs::write(lab.root.join("stop-refused"), "").unwrap();
        }
        let r = lab.upgrade();
        assert!(!r.stderr.contains("ROLLBACK INCOMPLETE"), "{case}: {r:#?}");
        assert!(
            !lab.root.join("run/upgrade-rollback.lock").exists(),
            "{case}"
        );
        assert_eq!(lab.state("northnarrow-agent"), "active", "{case}");
        if case != "stop-refused" {
            assert_eq!(r.status, 0, "{case}: {r:#?}");
            assert!(
                lab.windows().contains("window-stop 0.0.1 7 gate=y"),
                "{}",
                lab.windows()
            );
            assert!(
                r.calls.iter().any(|c| c == "start gated northnarrow-agent"),
                "the loop's pull: {r:#?}"
            );
            assert_eq!(
                started(&r, "northnarrow-agent"),
                ["northnarrow-agent 0.0.2"]
            );
        } else {
            assert_eq!(r.status, 3, "{r:#?}");
            assert_eq!(inodes(), before, "nothing put back: {r:#?}");
            assert!(r.stdout.contains("restored 0 file(s)"), "{r:#?}");
        }
    }
}

/// Named test (the re-check 2 of #689, PE-1): the upgrade's own gate
/// fails closed — one that cannot be made stops the upgrade before its
/// units' stop (nothing switched, the agent left running); one that cannot
/// be lifted after the switch stops it there, before any new unit starts.
#[test]
fn an_upgrade_s_gate_that_cannot_be_made_or_lifted_stops_it() {
    for case in ["unmade", "filled"] {
        let lab = tree_lab(&format!("forward-gate-{case}"), true, NEW);
        let run = lab.root.join("run");
        if case == "unmade" {
            assert!(
                Command::new("chmod")
                    .arg("0555")
                    .arg(&run)
                    .status()
                    .unwrap()
                    .success()
            );
        } else {
            fs::write(lab.root.join("fill-gate"), "").unwrap();
        }
        let r = lab.upgrade();
        let _ = Command::new("chmod").arg("0755").arg(&run).status();
        if case == "unmade" {
            assert_eq!(r.status, 3, "{r:#?}");
            assert!(r.stderr.contains("could not be made"), "{r:#?}");
            assert!(r.stderr.contains("UPGRADE FAILED — stop"), "{r:#?}");
            assert!(!lab.windows().contains("window-stop"), "{}", lab.windows());
            assert_eq!(lab.state("northnarrow-agent"), "active");
        } else {
            assert!(r.stderr.contains("could not be removed"), "{r:#?}");
            assert!(r.stderr.contains("UPGRADE FAILED — switch"), "{r:#?}");
            assert!(started(&r, "northnarrow-agent").is_empty(), "{r:#?}");
        }
    }
}

/// Named test (PROBE-PKGSTOP): a package's configure step stops the agent
/// after the unpack switched the files, holding the rollback's gate over
/// the stop as install.sh does (a refused stop lifts it). Any failure from
/// that stop to the units' start — the pin root not moved aside, the
/// previous programs not unloaded, a unit that did not stop, the step's
/// own body — rolls back: the previous files by their own inodes, then the
/// previous units. A gated restart's check seen once in a unit's cgroup is
/// no unit that did not stop (F2). With a watchdog not running (restarting
/// for ever: the lab's alma9 saw its restart start the unpacked one, which
/// the stop could not end), the pre-unpack hook makes the gate; a configure
/// step with no agent to hand over lifts it.
#[test]
fn a_package_s_configure_step_failing_after_its_stop_puts_the_previous_files_back() {
    use std::os::unix::fs::MetadataExt;
    let ino = |p: &Path| fs::metadata(p).unwrap().ino();
    let fns = [
        block("deploy/install.sh", "restore_order"),
        shell_fn("deploy/install.sh", "txn_backup"),
        shell_fn("deploy/install.sh", "txn_restore"),
        shell_fn("deploy/install.sh", "txn_on_exit"),
        shell_fn("deploy/install.sh", "txn_rollback"),
        shell_fn("deploy/install.sh", "txn_units_quiet"),
    ]
    .join("\n");
    let looping = "systemctl() { c systemctl \"$@\"; case \"$1 ${3:-}\" in \"is-active northnarrow-watchdog.service\") return 3;; \
                   is-active*) [ ! -e \"$T/agent-down\" ];; *) return 0;; esac; }";
    for case in [
        "move",
        "purge",
        "loop",
        "body",
        "stop-refused",
        "transient",
        "looping",
        "agent-gone",
    ] {
        let dir = pkg_case(&format!("pkg-stop-{case}"));
        fs::create_dir_all(dir.join("share")).unwrap();
        fs::write(dir.join("share/data.txt"), "old data").unwrap();
        let old = [
            ino(&dir.join("bin/northnarrow-agent")),
            ino(&dir.join("share/data.txt")),
        ];
        let prelude = format!(
            "pkg_keep_list() {{ echo $T/share/data.txt; }}\n\
             eval \"$(declare -f pkg_keep_files | sed 's#\\$f == /usr/\\*#$f == $T/*#')\"\n\
             STATE_DIR=$T/state\nHEALTH_NOTE=\nHEALTH_FAILURE=\nROLLBACK_MARKER=$T/marker\n\
             start_units() {{ c start_units \"$@\"; }}\nupgrade_health_check() {{ c health; }}\n\
             write_rollback_marker() {{ c marker; }}\nrollback_signed() {{ :; }}\ndurable_sync() {{ :; }}\n\
             pending_name_left() {{ :; }}\ntxn_stuck() {{ c txn_stuck \"$3\"; exit 4; }}\n\
             stop_nn_units() {{ c stop_nn_units gate=$([ -d \"$ROLLBACK_LOCK\" ] && echo y); [ ! -e \"$T/stop-refused\" ]; }}\n{fns}\n{}",
            if case == "looping" || case == "agent-gone" {
                looping
            } else {
                ""
            }
        );
        let (_, out, err) = pkg_run(
            &dir,
            &prelude,
            "pkg_handover_prepare >/dev/null; echo rc=$?",
        );
        assert!(out.contains("rc=0"), "{case}: {out}{err}");
        assert_eq!(
            dir.join("run/upgrade-rollback.lock").is_dir(),
            case == "looping" || case == "agent-gone",
            "{case}: the gate from the unpack"
        );
        // the unpack: new inodes at both names
        for f in ["bin/northnarrow-agent", "share/data.txt"] {
            fs::remove_file(dir.join(f)).unwrap();
            fs::write(dir.join(f), "new").unwrap();
        }
        let fail = match case {
            "move" => "handover_move_root() { return 1; }",
            "purge" => {
                fs::write(dir.join("admin-rc"), "1").unwrap();
                "wait_own_programs_unloaded() { return 1; }"
            }
            "loop" => "nn_unit_has_procs() { [ \"$1\" = northnarrow-agent ]; }",
            "transient" => {
                "nn_unit_has_procs() { [ \"$1\" = northnarrow-watchdog ] && [ ! -e \"$T/seen\" ] && : > \"$T/seen\"; }"
            }
            "agent-gone" => {
                fs::write(dir.join("agent-down"), "").unwrap();
                ""
            }
            "stop-refused" => {
                fs::write(dir.join("stop-refused"), "").unwrap();
                ""
            }
            _ => "",
        };
        let (st, out, err) = pkg_run(
            &dir,
            &format!("{prelude}\n{fail}"),
            "pkg_handover_load && pkg_handover_stop && { TXN_REASON='the step failed'; exit 1; }",
        );
        let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
        assert!(!dir.join("run/upgrade-rollback.lock").exists(), "{case}");
        if case == "agent-gone" {
            assert!(!err.contains("ROLLED BACK"), "{err}");
            continue;
        }
        assert!(calls.contains("stop_nn_units gate=y\n"), "{case}: {calls}");
        if case == "stop-refused" {
            assert_eq!(st, 1, "{out}{err}");
            assert!(!err.contains("ROLLED BACK"), "{err}");
            continue;
        }
        assert_eq!(st, 3, "{case}: {out}{err}");
        assert!(out.contains("restored 1 file(s)"), "{case}: {out}{err}");
        if case == "transient" || case == "looping" {
            assert!(
                err.contains("UPGRADE FAILED — stop: the step failed"),
                "{case}: {err}"
            );
        }
        let new = [
            ino(&dir.join("bin/northnarrow-agent")),
            ino(&dir.join("share/data.txt")),
        ];
        assert_eq!(new, old, "{case}: back by their own inodes: {err}");
        assert_eq!(
            fs::read_to_string(dir.join("bin/northnarrow-agent")).unwrap(),
            "old northnarrow-agent",
            "{case}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("share/data.txt")).unwrap(),
            "old data",
            "{case}"
        );
        let rolled = fs::read_to_string(dir.join("txn/package-rolled-back")).unwrap();
        assert!(rolled.contains("restored=agent 0.1"), "{case}: {rolled}");
    }
    // install.sh's own stop waits for quiet units the same way (F2)
    assert_eq!(
        read("deploy/install.sh")
            .matches("    txn_units_quiet || for u in northnarrow-watchdog northnarrow-agent; do\n")
            .count(),
        2
    );
    // the gate goes where install.sh's own goes: the new units loaded
    assert!(read("deploy/install.sh").contains(
        "\nif [[ $MODE == full ]] || (( ${PKG_HANDOVER:-0} )); then txn_unlock || exit 1; fi\n"
    ));
}

/// Named test (the re-check of #689, NEW-3; PROBE-P): a package's kept
/// inode (`.nn-keep`) or a role binary's (`.nn-prev`) changed since the
/// record is never put back: the restore refuses before it places
/// anything, naming it.
#[test]
fn a_kept_inode_changed_since_the_record_is_never_put_back() {
    for (case, kept) in [
        ("prev", "bin/.northnarrow-agent.nn-prev"),
        ("keep", "units/.northnarrow-agent.service.nn-keep"),
        // one planted after the record, for a package file that had none
        ("planted", "share/.unkept.nn-keep"),
    ] {
        let (dir, txn, _) = resume_case(&format!("kept-changed-{case}"));
        let (_, out, err) = pkg_run(
            &dir,
            &resume_prelude(&txn, "HANDOVER=1\nPKG_HANDOVER=1"),
            &format!("echo changed >> \"$T/{kept}\"\ntxn_restore; echo rc=$?"),
        );
        assert!(
            out.contains("rc=1") && !out.contains("load-failed"),
            "{kept}: {out}{err}"
        );
        assert!(
            err.contains(&format!(
                "{}/{kept} is not the file backed up as",
                dir.display()
            )),
            "{kept}: {err}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("units/northnarrow-agent.service")).unwrap(),
            "new unit"
        );
        assert_eq!(
            fs::read_to_string(dir.join("bin/northnarrow-watchdog")).unwrap(),
            "new northnarrow-watchdog"
        );
    }
}

/// Named test (the re-check of #689, NEW-1/NEW-8): both role units refuse
/// to start while a rollback holds its gate — an empty directory on the
/// tmpfs /run, the one install.sh makes and the agent's round reports —
/// a command, not a Condition (DEP-004: the start fails, never silently
/// skipped), outside the sandbox (`+`), their first command after bpffs's
/// check (before the agent's pin lock). Nothing an installer writes runs.
#[test]
fn our_units_do_not_start_while_a_rollback_holds_its_gate() {
    let lock = "/run/northnarrow/upgrade-rollback.lock";
    assert!(
        read("crates/nn-linux/src/upgrade_rollback.rs")
            .contains(&format!("pub const ROLLBACK_LOCK_PATH: &str = \"{lock}\";"))
    );
    let install = read("deploy/install.sh");
    assert!(install.contains("\nRUN_DIR=${RUN_DIR:-/run/northnarrow}\n"));
    assert!(install.contains("\nROLLBACK_LOCK=$RUN_DIR/upgrade-rollback.lock\n"));
    let line = format!("ExecStartPre=+/usr/bin/test ! -e {lock}");
    for unit in ["northnarrow-agent", "northnarrow-watchdog"] {
        let body = read(&format!("deploy/systemd/{unit}.service"));
        let at = body
            .find(&format!("\n{line}\n"))
            .unwrap_or_else(|| panic!("{unit}: no gate"));
        let first = body
            .match_indices("\nExec")
            .map(|(i, _)| i)
            .find(|i| !body[*i..].starts_with("\nExecStartPre=/usr/bin/mountpoint "));
        assert_eq!(first, Some(at), "{unit}: the gate first");
        assert!(!body.lines().any(|l| l.starts_with("Condition")));
    }
    let dir = case_dir("unit-gate");
    let l = dir.join("upgrade-rollback.lock");
    let words: Vec<String> = line
        .strip_prefix("ExecStartPre=+")
        .unwrap()
        .replace(lock, &l.display().to_string())
        .split(' ')
        .map(str::to_string)
        .collect();
    let starts = || {
        Command::new(&words[0])
            .args(&words[1..])
            .status()
            .unwrap()
            .success()
    };
    assert!(starts(), "no gate");
    fs::create_dir(&l).unwrap();
    assert!(!starts(), "the gate held");
    fs::remove_dir(&l).unwrap();
    fs::write(&l, "").unwrap();
    assert!(!starts(), "anything there");
}

/// Named test (the review of #689, F1): the one bash a unit of ours starts
/// (uninstall.sh's finish unit) runs in privileged mode, which reads
/// nothing of the service manager's environment: a `BASH_ENV` file is not
/// sourced (as root, before the script's first command), `SHELLOPTS=noexec`
/// does not make the script a silent no-op — the same run without `-p`
/// does both (the hazard).
#[test]
fn a_bash_our_units_start_reads_nothing_of_the_manager_s_environment() {
    let un = read("deploy/uninstall.sh");
    let exec = un
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart=/bin/bash -p "))
        .expect("the finish unit's bash -p");
    assert!(exec.starts_with("$FINISH_DIR/uninstall.sh "), "{exec}");
    let dir = case_dir("unit-bash-env");
    let script = dir.join("script.sh");
    fs::write(&script, format!("echo ran >> \"{}/ran\"\n", dir.display())).unwrap();
    let evil = dir.join("evil.sh");
    fs::write(
        &evil,
        format!("echo sourced >> \"{}/evil\"\n", dir.display()),
    )
    .unwrap();
    let evil = evil.display().to_string();
    let run = |p: bool, env: &[(&str, &str)]| {
        let _ = fs::remove_file(dir.join("ran"));
        let _ = fs::remove_file(dir.join("evil"));
        let mut cmd = Command::new("/bin/bash");
        if p {
            cmd.arg("-p");
        }
        let ok = cmd
            .arg(&script)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .envs(env.iter().copied())
            .status()
            .unwrap()
            .success();
        (ok, dir.join("ran").exists(), dir.join("evil").exists())
    };
    let hostile = [
        ("BASH_ENV", evil.as_str()),
        ("ENV", evil.as_str()),
        ("SHELLOPTS", "noexec"),
        ("BASHOPTS", "extdebug"),
        ("CDPATH", "/tmp"),
        ("GLOBIGNORE", "*"),
    ];
    assert_eq!(run(true, &hostile), (true, true, false));
    for one in &hostile {
        assert_eq!(run(true, &[*one]), (true, true, false), "{one:?}");
    }
    assert_eq!(
        run(false, &[("BASH_ENV", evil.as_str())]),
        (true, true, true)
    );
    assert_eq!(run(false, &[("SHELLOPTS", "noexec")]), (true, false, false));
}

/// Ratchet (the review of #689, F1, and its re-check's survivors R02, R33,
/// R34): no unit we ship runs a shell or a file an installer writes —
/// every Exec line's program is one of our binaries or a fixed system tool
/// — and each unsets what the agent's unit unsets (the loader's and
/// bash's start-up variables, `start_check::LOADER_ENV` and `SHELL_ENV`),
/// uninstall.sh's finish unit too (`bash -p`, no command string); every
/// shell our scripts and package hooks start is `bash -p` (rollback.sh's
/// shebang, the hooks' `bash -p install.sh`, the scripts' own re-runs,
/// the take-down's window command) — never `sh`, never `env bash`.
#[test]
fn our_units_and_hooks_start_no_shell_without_p() {
    const PROGRAMS: &[&str] = &[
        "/usr/local/bin/northnarrow-agent",
        "/usr/local/bin/northnarrow-watchdog",
        "/usr/bin/test",
        "/usr/bin/mountpoint",
        "/bin/mkdir",
    ];
    let unit_unset = |text: &str| -> Vec<String> {
        let mut v: Vec<String> = text
            .lines()
            .filter_map(|l| l.strip_prefix("UnsetEnvironment="))
            .flat_map(|l| l.split_whitespace().map(str::to_string).collect::<Vec<_>>())
            .collect();
        v.sort();
        v
    };
    let shipped = unit_unset(&read("deploy/systemd/northnarrow-agent.service"));
    for n in [
        "BASH_ENV",
        "ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "CDPATH",
        "GLOBIGNORE",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
    ] {
        assert!(shipped.iter().any(|s| s == n), "{n}");
    }
    let mut units = 0;
    for e in fs::read_dir(repo_root().join("deploy/systemd")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("service") {
            continue;
        }
        let text = fs::read_to_string(&p).unwrap().replace("\\\n", " ");
        for l in text.lines() {
            let Some((k, v)) = l.split_once('=') else {
                continue;
            };
            if !k.starts_with("Exec") {
                continue;
            }
            let program = v
                .trim_start_matches(['-', '+', '@', '!', ':'])
                .split_whitespace()
                .next()
                .unwrap_or("");
            assert!(PROGRAMS.contains(&program), "{}: `{l}`", p.display());
        }
        assert_eq!(unit_unset(&text), shipped, "{}", p.display());
        units += 1;
    }
    assert!(units >= 3);
    // the finish unit uninstall.sh writes, as it writes it
    let un = read("deploy/uninstall.sh");
    let unit = &un[un
        .find("cat > \"$UNIT_DIR/$FINISH_UNIT\" <<EOT\n")
        .expect("the finish unit")..];
    let unit = &unit[..unit.find("\nEOT\n").unwrap()];
    let exec = unit
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .unwrap();
    let words: Vec<&str> = exec.split_whitespace().collect();
    assert_eq!(&words[..2], ["/bin/bash", "-p"], "{exec}");
    assert!(
        !words
            .iter()
            .any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('c')),
        "{exec}"
    );
    assert!(
        unit.contains("\nUnsetEnvironment=$NN_UNIT_UNSET\n"),
        "{unit}"
    );
    let listed = un
        .lines()
        .find_map(|l| l.trim_start().strip_prefix("local NN_UNIT_UNSET=\""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("NN_UNIT_UNSET");
    let mut listed: Vec<String> = listed.split(' ').map(str::to_string).collect();
    listed.sort();
    assert_eq!(
        listed, shipped,
        "the finish unit unsets what our units unset"
    );
    // every shell a script of ours starts: `bash -p`
    let boundary = |c: Option<char>| c.is_none_or(|c| " \t;|&(`\"'=/".contains(c));
    let shells = |name: &str, text: &str| {
        for l in text.lines() {
            let t = l.trim_start();
            if t.starts_with('#') {
                continue;
            }
            for sh in ["bash", "sh", "dash", "zsh", "ksh"] {
                for (at, _) in t.match_indices(sh) {
                    let end = at + sh.len();
                    let before = t[..at].chars().last();
                    let after = t[end..].chars().next();
                    if !boundary(before) || !after.is_none_or(|c| " \t\"';)".contains(c)) {
                        continue;
                    }
                    if before == Some('/') && !t[..at].ends_with("/bin/") {
                        continue;
                    }
                    // prose: "this bash ($BASH_VERSION)"
                    if t[end..].starts_with(" (") {
                        continue;
                    }
                    let rest = &t[end..];
                    assert!(
                        sh == "bash"
                            && [" -p ", " -p'", " -p\""]
                                .iter()
                                .any(|p| rest.starts_with(p)),
                        "{name}: `{l}` starts a shell that is not `bash -p`"
                    );
                }
            }
        }
    };
    let install = read("deploy/install.sh");
    assert!(install.contains("        echo '#!/bin/bash -p'\n"));
    // and, as root, the system's tools only: none found first in /usr/local
    assert!(install.contains(
        "# <<< test_only_env\n# as root, the system's own tools: never one placed first in /usr/local\n\
         (( NN_TEST_HARNESS )) || PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
    ));
    shells("install.sh", &install);
    shells("uninstall.sh", &un);
    for e in fs::read_dir(repo_root().join("deploy/release/pkg")).unwrap() {
        let p = e.unwrap().path();
        shells(&p.display().to_string(), &fs::read_to_string(&p).unwrap());
    }
}

/// Named test: the take-down of a handover the new agent did not complete
/// holds the rollback's gate before the new agent's exit — a watchdog
/// restarting forever (systemd older than 254) pulls the agent's start
/// there — and before the new set's root is emptied.
#[test]
fn a_handover_s_take_down_holds_the_gate_before_the_new_agent_s_exit() {
    let dir = handover_case("handover-take-down-gate", 0);
    fs::create_dir_all(dir.join("bpf/northnarrow-handover")).unwrap();
    fs::write(dir.join("handover.state"), "signed kept 7 no proof\n").unwrap();
    let down =
        "HANDOVER_EXIT_WAIT=1\nsystemctl() { [ \"$1\" = is-active ] && return 3; return 0; }";
    let (_, out, err) = handover_run(
        &dir,
        down,
        "gated() { [ -d \"$ROLLBACK_LOCK\" ] && echo \"$1 gated\" >> \"$T/calls\"; }\n\
         handover_wait_exit() { gated exit; }\nhandover_empty_root() { gated empty; }\n\
         handover_take_down; echo rc=$?",
    );
    assert!(out.contains("rc=0"), "{out}{err}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(
        calls.contains("exit gated\n") && calls.contains("empty gated\n"),
        "{calls}"
    );
}

/// Lot 2.4d: `NN_PKG_PENDING` as mk-packages renders it into the
/// pre-unpack hook (each digest a distinct 64-hex value).
fn pkg_pending_value() -> String {
    let mut v = String::from("version=0.2.0~alpha");
    for (i, n) in [
        "northnarrow-agent",
        "northnarrow-watchdog",
        "nn-admin",
        "northnarrow-scan",
        "ebpf_object",
    ]
    .iter()
    .enumerate()
    {
        v.push_str(&format!(" {n}={}", format!("{i}").repeat(64)));
    }
    v
}

/// Named test (lot 2.4d, the pending manifest): the pre-unpack hook of an
/// upgrade records the digests of the binaries the package brings beside
/// the install manifest, bound to it (`supersedes`: its SHA-256), for a
/// boot before the configure step (the agent verifies the binaries in
/// place against it while it supersedes the manifest). One already there
/// goes first; an install (no manifest), digests that are not the five
/// names' 64-hex values (or the template not rendered) write none and say
/// so; nothing of it fails the hook. The configure step's manifest removes
/// it, a rollback too; the prepared handover and the stop path write it.
#[test]
fn the_pre_unpack_hook_records_the_package_s_binaries_as_pending() {
    let dir = pkg_case("pkg-pending");
    let etc = dir.join("etc");
    fs::create_dir_all(&etc).unwrap();
    let pending = etc.join("install-manifest.pending.json");
    let prelude = format!("ETC_DIR=$T/etc\nNN_PKG_PENDING='{}'", pkg_pending_value());
    // an install: no manifest, nothing pending (a stale one removed)
    fs::write(&pending, "stale").unwrap();
    let (rc, out, err) = pkg_run(&dir, &prelude, "pkg_pending_manifest; echo rc=$?");
    assert!(out.contains("rc=0") && !pending.exists(), "{out}{err}");
    // an upgrade: bound to the manifest in place
    fs::write(etc.join("install-manifest.json"), "{\"version\":\"0.1\"}\n").unwrap();
    let (rc2, out, err) = pkg_run(&dir, &prelude, "pkg_pending_manifest; echo rc=$?");
    assert_eq!((rc, rc2), (0, 0));
    assert!(
        out.contains("recorded as pending") && out.contains("rc=0"),
        "{out}{err}"
    );
    let want = Command::new("sh")
        .arg("-c")
        .arg("sha256sum < \"$1\" | cut -d' ' -f1")
        .arg("sh")
        .arg(etc.join("install-manifest.json"))
        .output()
        .unwrap();
    let want = String::from_utf8_lossy(&want.stdout).trim().to_string();
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&pending).unwrap())
        .unwrap_or_else(|e| panic!("the pending manifest is JSON: {e}"));
    assert_eq!(v["supersedes"], want.as_str());
    assert_eq!(v["version"], "0.2.0~alpha");
    assert_eq!(v["provenance"], "package");
    assert_eq!(v["bin_dir"], dir.join("bin").display().to_string());
    let files = v["files"].as_object().unwrap();
    assert_eq!(files.len(), 5, "{v}");
    assert_eq!(files["northnarrow-agent"], "0".repeat(64));
    assert_eq!(files["ebpf_object"], "4".repeat(64));
    // malformed: none written, said, never a failure
    for (bad, why) in [
        ("@PKG_PENDING@".to_string(), "the template not rendered"),
        (
            pkg_pending_value().replace(" nn-admin=", " other="),
            "a name missing",
        ),
        (
            pkg_pending_value().replace(&"1".repeat(64), "XYZ"),
            "not a digest",
        ),
        (
            pkg_pending_value().replace("version=0.2.0~alpha", "version=a;b"),
            "a version that is not one",
        ),
        (
            format!(
                "{} northnarrow-agent={}",
                pkg_pending_value(),
                "9".repeat(64)
            )
            .replace(" nn-admin=", " other="),
            "a name twice",
        ),
    ] {
        let p = format!("ETC_DIR=$T/etc\nNN_PKG_PENDING='{bad}'");
        let (rc, out, err) = pkg_run(&dir, &p, "pkg_pending_manifest; echo rc=$?");
        assert!(rc == 0 && out.contains("rc=0"), "{why}: {out}{err}");
        assert!(err.contains("no pending install manifest"), "{why}: {err}");
        assert!(!pending.exists(), "{why}: a pending manifest was written");
    }
    // the hooks' sites
    let install = read("deploy/install.sh");
    let wim = &install[install.find("write_install_manifest() {").unwrap()..];
    let wim = &wim[..wim.find("install manifest written to").unwrap()];
    assert!(
        wim.find("mv -fT \"$manifest.nn-new\" \"$manifest\"")
            .unwrap()
            < wim
                .find("rm -f -- \"$ETC_DIR/install-manifest.pending.json\"")
                .unwrap(),
        "the configure step's manifest removes the pending one after it is in place"
    );
    let blk = block("deploy/install.sh", "package_handover");
    for f in ["pkg_handover_prepare() {", "pkg_handover_rolled_back() {"] {
        let body = &blk[blk.find(f).unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(
            body.contains("pkg_pending_manifest")
                || body.contains("rm -f -- \"$(pkg_pending_file)\""),
            "{f}"
        );
    }
    let main = &install[install.find("# <<< package_handover").unwrap()..];
    let stop = &main[main.find("    # Lot 2.4d: what the unpack brings").unwrap()..];
    assert!(
        stop.find("pkg_pending_manifest").unwrap() < stop.find("exit 0").unwrap(),
        "the stop path records it before it hands over to the unpack"
    );
    let preinst = read("deploy/release/pkg/preinst.sh");
    assert!(preinst.contains("pending='@PKG_PENDING@'"), "{preinst}");
    assert!(
        preinst.contains("NN_PKG_PENDING=\"$pending\" BIN_DIR=\"$bindir\""),
        "{preinst}"
    );
    let mk = read("deploy/release/mk-packages.sh");
    assert!(
        mk.contains("/^pending=.@PKG_PENDING@.$/"),
        "mk-packages renders it"
    );
}

/// Named test (lot 2.4d, the review of #677, F1): while the previous agent
/// runs on through the unpack (the prepared handover), the pre-unpack hook
/// only STAGES the pending manifest and hands it to the running agent
/// (`nn-admin window-pending`, with the SHA-256 of the bytes the hook
/// wrote); the agent puts its own protected copy in place. Bytes changed
/// before the agent read them, an agent that refuses, or an nn-admin that
/// cannot ask (an older release) leave NO pending manifest — that boot
/// refuses the new binaries, as before 2.4d — said, and never a failure.
#[test]
fn the_running_agent_adopts_the_pending_manifest_the_hook_stages() {
    let dir = pkg_case("pkg-pending-adopt");
    let etc = dir.join("etc");
    fs::create_dir_all(&etc).unwrap();
    fs::write(etc.join("install-manifest.json"), "{\"version\":\"0.1\"}\n").unwrap();
    let pending = etc.join("install-manifest.pending.json");
    let staged = etc.join("install-manifest.pending.json.nn-new");
    // the running agent, as the test sees it: the staged bytes' digest must
    // be the one asked, then its copy goes in place ($T/racer: another
    // process rewrites the staged file first)
    write_exec(
        &dir.join("bin/nn-admin"),
        "echo \"nn-admin $*\" >> \"$T/calls\"\n\
         [ \"$1\" = window-pending ] || exit 0\n\
         s=$T/etc/install-manifest.pending.json.nn-new\n\
         [ ! -e \"$T/racer\" ] || echo forged >> \"$s\"\n\
         [ ! -e \"$T/refuse\" ] || { echo 'refused: no pin root' >&2; exit 9; }\n\
         d=$(sha256sum < \"$s\" | cut -d' ' -f1)\n\
         [ \"$3\" = \"$d\" ] || { echo \"refused: $s is not what the installer wrote\" >&2; exit 9; }\n\
         cp \"$s\" \"$s.copy\" && mv -f \"$s.copy\" \"$T/etc/install-manifest.pending.json\" && rm -f \"$s\"",
    );
    let prelude = format!("NN_PKG_PENDING='{}'", pkg_pending_value());
    let run = |what: &str| {
        let _ = fs::remove_file(dir.join("calls"));
        let (rc, out, err) = pkg_run(&dir, &prelude, "pkg_pending_manifest adopt; echo rc=$?");
        assert!(rc == 0 && out.contains("rc=0"), "{what}: {out}{err}");
        let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
        (out, err, calls)
    };
    // adopted: in place, nothing staged left, the digest of the bytes written
    let (out, err, calls) = run("adopted");
    assert!(out.contains("protected by the running agent"), "{out}{err}");
    assert!(pending.exists() && !staged.exists(), "{out}{err}");
    let text = fs::read(&pending).unwrap();
    let digest = Command::new("sh")
        .arg("-c")
        .arg("sha256sum < \"$1\" | cut -d' ' -f1")
        .arg("sh")
        .arg(&pending)
        .output()
        .unwrap();
    let digest = String::from_utf8_lossy(&digest.stdout).trim().to_string();
    assert_eq!(digest.len(), 64, "{digest}");
    assert!(
        calls.contains(&format!("nn-admin window-pending --sha256 {digest}")),
        "{calls}"
    );
    let v: serde_json::Value = serde_json::from_slice(&text).unwrap();
    assert_eq!(v["version"], "0.2.0~alpha");
    // refused, or written by another process first: none left, said
    for (knob, why) in [
        ("refuse", "the agent refuses"),
        ("racer", "another writer first"),
    ] {
        fs::write(dir.join(knob), "").unwrap();
        let (out, err, _) = run(why);
        fs::remove_file(dir.join(knob)).unwrap();
        assert!(
            err.contains("the running agent did not take the pending install manifest")
                && err.contains("refused"),
            "{why}: {out}{err}"
        );
        assert!(!pending.exists() && !staged.exists(), "{why}: {out}{err}");
    }
    // written by another process between the hook's write and its digest
    // (its chmod, here): the digest is the bytes the hook wrote, never the
    // file read back — the agent refuses, none left
    let early = format!(
        "{prelude}\nchmod() {{ command chmod \"$@\"; echo forged >> \"$T/etc/install-manifest.pending.json.nn-new\"; }}"
    );
    let (rc, out, err) = pkg_run(&dir, &early, "pkg_pending_manifest adopt; echo rc=$?");
    assert!(rc == 0 && out.contains("rc=0"), "{out}{err}");
    assert!(
        err.contains("the running agent did not take the pending install manifest"),
        "an early writer: {out}{err}"
    );
    assert!(!pending.exists() && !staged.exists(), "{out}{err}");
    // an nn-admin that cannot ask: none, said, nothing asked
    fs::write(dir.join("old-admin"), "").unwrap();
    let (out, err, calls) = run("an older nn-admin");
    assert!(
        err.contains("cannot hand the pending install manifest"),
        "{out}{err}"
    );
    assert!(!pending.exists() && !staged.exists() && !calls.contains("window-pending"));
    // the prepared handover adopts; the stop path (nothing runs) writes it
    let blk = block("deploy/install.sh", "package_handover");
    let prep = &blk[blk.find("pkg_handover_prepare() {").unwrap()..];
    let prep = &prep[..prep.find("\n}\n").unwrap()];
    assert!(prep.contains("    pkg_pending_manifest adopt\n"), "{prep}");
    let install = read("deploy/install.sh");
    let stop = &install[install
        .find("    # Lot 2.4d: what the unpack brings")
        .unwrap()..];
    assert!(stop.contains("    pkg_pending_manifest\n"));
}

/// Named test (lot 2.4d, the fix round 2 of #677, N1): a pending
/// manifest's name the removal cannot take — another name of a protected
/// file there, such as a member's hard link to `admin.pub`, whose names no
/// window removes — is said and never stops the step (the hook, the
/// configure step's manifest, a rollback, `txn_restore`): the running
/// agent refuses to adopt over it, and a boot refuses it as a pending
/// manifest. On main the configure step's `rm -f` stopped the step under
/// `set -e`.
#[test]
fn a_pending_name_the_removal_cannot_take_is_said_and_never_stops_the_step() {
    let dir = pkg_case("pkg-pending-name-left");
    let etc = dir.join("etc");
    fs::create_dir_all(&etc).unwrap();
    fs::write(
        etc.join("install-manifest.pending.json"),
        "a key file's bytes",
    )
    .unwrap();
    // the removal refused, as the kernel refuses it (nothing removed)
    let prelude = "set -e\nrm() { return 1; }";
    let (rc, out, err) = pkg_run(&dir, prelude, "pkg_pending_manifest adopt; echo rc=$?");
    assert!(rc == 0 && out.contains("rc=0"), "{out}{err}");
    assert!(
        err.contains("install-manifest.pending.json could not be removed")
            && err.contains("remove it yourself in one boot with both units masked"),
        "{out}{err}"
    );
    // gone: nothing said
    fs::remove_file(etc.join("install-manifest.pending.json")).unwrap();
    let (rc, out, err) = pkg_run(&dir, "set -e", "pkg_pending_manifest adopt; echo rc=$?");
    assert!(
        rc == 0 && out.contains("rc=0") && !err.contains("could not be removed"),
        "{out}{err}"
    );
    // every site of the removal says it and goes on
    let install = read("deploy/install.sh");
    for site in [
        "    rm -f -- \"$ETC_DIR/install-manifest.pending.json\" || pending_name_left\n",
        "|| rm -f -- \"$ETC_DIR/install-manifest.pending.json\" || pending_name_left\n",
        "    rm -f -- \"$(pkg_pending_file)\" || pending_name_left\n",
        "    rm -f -- \"$out\" \"$out.nn-new\" \"$out.nn-adopt\" || pending_name_left\n",
    ] {
        assert_eq!(install.matches(site).count(), 1, "{site}");
    }
    let bare = install
        .lines()
        .filter(|l| {
            l.contains("rm -f") && l.contains("pending") && !l.contains("pending_name_left")
        })
        .collect::<Vec<_>>();
    assert!(
        bare.is_empty(),
        "a removal of the pending name that can stop the step: {bare:?}"
    );
}

/// Named test (lot 2.4d, the review of #677, F1): an unpack that failed
/// (postrm `abort-upgrade`) leaves no pending install manifest, nor a
/// staged one: dpkg put the previous files back, it binds nothing.
#[test]
fn an_aborted_upgrade_leaves_no_pending_manifest() {
    let dir = pkg_case("pkg-abort-pending");
    let etc = dir.join("etc");
    fs::create_dir_all(&etc).unwrap();
    for f in [
        "install-manifest.pending.json",
        "install-manifest.pending.json.nn-new",
    ] {
        fs::write(etc.join(f), "{}").unwrap();
    }
    fs::write(etc.join("install-manifest.json"), "{}").unwrap();
    let out = Command::new("sh")
        .arg(repo_root().join("deploy/release/pkg/postrm.sh"))
        .arg("abort-upgrade")
        .env("PKG_HANDOVER_FILE", dir.join("txn/package-handover"))
        .env("BIN_DIR", dir.join("bin"))
        .env("ETC_DIR", &etc)
        .env("PKG_RESTART_FILE", dir.join("pkg-restart"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        !etc.join("install-manifest.pending.json").exists(),
        "{out:?}"
    );
    assert!(!etc.join("install-manifest.pending.json.nn-new").exists());
    assert!(
        etc.join("install-manifest.json").exists(),
        "the manifest untouched"
    );
    let postrm = read("deploy/release/pkg/postrm.sh");
    assert!(postrm.contains("        drop_pending\n        drop_prepared || true\n"));
}

/// Named test (lot 2.4d, the pending manifest of the script flow): an
/// `install.sh --upgrade` killed or powered off between its switch and the
/// manifest's rewrite had the same hole as the package flow — the boot
/// refused the new binaries. Just before the switch it records the digests
/// of the very files it staged (and of the eBPF object), with its own
/// provenance, as pending; a rollback (the files the previous version's
/// again) removes it.
#[test]
fn an_upgrade_by_the_script_records_its_staged_binaries_as_pending_before_its_switch() {
    let sha = |p: &Path| -> String {
        let o = Command::new("sha256sum").arg(p).output().unwrap();
        String::from_utf8_lossy(&o.stdout)[..64].to_string()
    };
    let dir = pkg_case("script-pending");
    let etc = dir.join("etc");
    fs::create_dir_all(&etc).unwrap();
    fs::write(etc.join("install-manifest.json"), "{\"old\": 1}\n").unwrap();
    let names = ["agent", "watchdog", "admin", "scan", "ebpf"];
    for n in names {
        fs::write(dir.join(format!("stage-{n}")), format!("new build {n}")).unwrap();
    }
    let (rc, out, err) = pkg_run(
        &dir,
        "PROVENANCE=signed-checksums",
        "pending_switch 'northnarrow-agent 0.2.1' $T/stage-agent $T/stage-watchdog $T/stage-admin $T/stage-scan $T/stage-ebpf; echo rc=$?",
    );
    assert!(rc == 0 && out.contains("rc=0"), "{out}{err}");
    let v: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(etc.join("install-manifest.pending.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(v["version"], "0.2.1");
    assert_eq!(v["provenance"], "signed-checksums");
    let sup = sha(&etc.join("install-manifest.json"));
    assert_eq!(v["supersedes"], sup.as_str());
    for (k, n) in [
        "northnarrow-agent",
        "northnarrow-watchdog",
        "nn-admin",
        "northnarrow-scan",
        "ebpf_object",
    ]
    .into_iter()
    .zip(names)
    {
        let d = sha(&dir.join(format!("stage-{n}")));
        assert_eq!(v["files"][k], d.as_str(), "{k}");
    }
    // a staged file that cannot be read: nothing pending (the boot refuses, as before)
    let (_, _, err) = pkg_run(
        &dir,
        "PROVENANCE=attested",
        "pending_switch 'northnarrow-agent 0.2.1' $T/none $T/stage-watchdog $T/stage-admin $T/stage-scan $T/stage-ebpf",
    );
    assert!(err.contains("no pending install manifest"), "{err}");
    assert!(!etc.join("install-manifest.pending.json").exists());
    // the sites: before the switch's renames, only on an upgrade; the rollback removes it
    let install = read("deploy/install.sh");
    let call = install
        .find("    pending_switch \"$new_ver\" \"$BIN_DIR/northnarrow-agent.nn-new\" \"$BIN_DIR/northnarrow-watchdog.nn-new\" \\\n        \"$BIN_DIR/nn-admin.nn-new\" \"$BIN_DIR/northnarrow-scan.nn-new\" \"$EBPF_ARTIFACT\"")
        .expect("the switch records the pending manifest");
    let switch = install
        .find("echo \"install.sh: switching binaries and units (rename)\"")
        .unwrap();
    assert!(call < switch);
    assert!(install[..call].ends_with("if (( UPGRADE )); then\n"));
    // the staged copies' digests, after they were compared with the tree's
    let cmp = install[..call]
        .rfind("for staged in ")
        .expect("the staged copies compared");
    assert!(
        install[cmp..call].contains("cmp -s"),
        "{}",
        &install[cmp..call]
    );
    let restore = &install[install.find("txn_restore() {").unwrap()..];
    let restore = &restore[..restore.find("\n}\n").unwrap()];
    assert!(
        restore.contains("rm -f -- \"$ETC_DIR/install-manifest.pending.json\""),
        "{restore}"
    );
}

/// Named test (lot 2.4d; the re-check of #674, N2): the rpm resumes a
/// package transaction interrupted in another boot in its %post, which
/// leaves the health check to its %posttrans — the other boot's copies
/// stay until that check passed, then go (they stayed until the next
/// package event); a check that fails keeps them, and the restart list
/// that names them, for the next attempt. A line of the list that is
/// neither one of our units nor a transaction under the upgrade root is
/// ignored.
#[test]
fn an_rpm_resume_drops_the_other_boot_s_transaction_once_its_check_passed() {
    let setup = |name: &str, build: Build| -> (Lab, PathBuf) {
        let lab = Lab::new(name);
        lab.binaries("new", build);
        let r = lab.install("new", &["--source-tree"]);
        assert_eq!(r.status, 0, "{r:#?}");
        assert!(lab.systemctl(&[
            "enable",
            "northnarrow-agent.service",
            "northnarrow-watchdog.service"
        ]));
        fs::write(lab.root.join("state.northnarrow-agent"), "failed\n").unwrap();
        let txn = lab.root.join("txn/20261201T000000Z-1");
        fs::create_dir_all(txn.join("backup")).unwrap();
        fs::write(txn.join("targets"), "/usr/bin/northnarrow-agent\n").unwrap();
        fs::write(
            lab.root.join("txn/package-handover"),
            format!(
                "txn={}\nold_ver=agent 0.0.1\nunits=northnarrow-watchdog northnarrow-agent\nwindow=5\nroot=700 7000\nboot=a-boot-before\nat=x\n",
                txn.display()
            ),
        )
        .unwrap();
        (lab, txn)
    };
    let (lab, txn) = setup("pkg-resume-rpm-drop", NEW);
    let r = lab.package(&["--package-configure", "--defer-health-check"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(
        txn.join("backup").is_dir() && lab.root.join("txn/package-handover").exists(),
        "kept for %posttrans's check"
    );
    let list = fs::read_to_string(lab.root.join("pkg-restart")).unwrap();
    assert!(
        list.lines()
            .any(|l| l == format!("resume={}", txn.display())),
        "{list}"
    );
    // a line that is not ours is ignored
    fs::write(
        lab.root.join("pkg-restart"),
        format!("{list}resume=/etc\nsomething-else\n"),
    )
    .unwrap();
    let r = lab.package(&["--package-verify"]);
    assert_eq!(r.status, 0, "{r:#?}");
    assert!(r.stdout.contains("health check passed"), "{r:#?}");
    assert!(
        r.stdout.contains("its copies") && !txn.exists(),
        "dropped once the check passed: {r:#?}"
    );
    assert!(!lab.root.join("txn/package-handover").exists());
    assert!(Path::new("/etc").is_dir());

    // a check that fails keeps them
    let (lab, txn) = setup(
        "pkg-resume-rpm-unhealthy",
        Build {
            agent_fail: "health",
            ..NEW
        },
    );
    let r = lab.package(&["--package-configure", "--defer-health-check"]);
    assert_eq!(r.status, 0, "{r:#?}");
    let r = lab.package(&["--package-verify"]);
    assert_eq!(r.status, 1, "{r:#?}");
    assert!(
        txn.join("backup").is_dir() && lab.root.join("txn/package-handover").exists(),
        "kept: {r:#?}"
    );
    assert!(lab.root.join("pkg-restart").exists());
}

/// Named test (lot 2.4d; the re-check of #674, N4): whether a previous set
/// of ours may still name the kept inodes fails closed — a canonical pin
/// root that is there but whose listing is refused or fails, or that is
/// not a directory, counts as a live set (its links stay); only one that
/// is absent, or listed empty, counts as none.
#[test]
fn a_pin_root_that_cannot_be_listed_counts_as_a_live_set() {
    let dir = pkg_case("pkg-root-unlisted");
    let probe = "pkg_prev_set_lives root; echo rc=$?";
    let (_, out, err) = pkg_run(&dir, "", probe);
    assert!(out.contains("rc=1"), "an empty root: none: {out}{err}");
    let (_, out, err) = pkg_run(&dir, "ls() { return 2; }", probe);
    assert!(out.contains("rc=0"), "a failed listing: alive: {out}{err}");
    let (_, out, err) = pkg_run(
        &dir,
        "ls() { echo 'ls: Permission denied' >&2; return 2; }",
        probe,
    );
    assert!(out.contains("rc=0"), "a refused listing: alive: {out}{err}");
    fs::write(dir.join("bpf/northnarrow/x"), "").unwrap();
    let (_, out, err) = pkg_run(&dir, "", probe);
    assert!(out.contains("rc=0"), "a pin: alive: {out}{err}");
    fs::remove_dir_all(dir.join("bpf/northnarrow")).unwrap();
    let (_, out, err) = pkg_run(&dir, "", probe);
    assert!(out.contains("rc=1"), "absent: none: {out}{err}");
    fs::write(dir.join("bpf/northnarrow"), "").unwrap();
    let (_, out, err) = pkg_run(&dir, "", probe);
    assert!(out.contains("rc=0"), "not a directory: alive: {out}{err}");
}

/// Named test (lot 2.4d; the re-check of #674, N6): the removal (the
/// package's hook runs `uninstall.sh --package`, and `uninstall.sh` by
/// hand) drops the links an upgrade kept beside our files by their inodes
/// once no pin root of ours is left — the role binaries' `.nn-prev`, the
/// deferred record's links (ours by their names only) and a transaction
/// that never ended (its keep list, its copies, its state); with a pin
/// root of ours (canonical, handover or next) still there, all stay. They
/// leaked for good (two hidden copies of the old binaries in the binaries'
/// directory; `--purge` deleted the record that named them).
#[test]
fn the_removal_drops_the_links_an_upgrade_kept_once_no_set_is_left() {
    let dir = case_dir("uninstall-kept-links");
    let (bin, share, txn) = (dir.join("bin"), dir.join("share"), dir.join("txn"));
    for d in [&bin, &share, &txn.join("t1/backup")] {
        fs::create_dir_all(d).unwrap();
    }
    let prev = [
        bin.join(".northnarrow-agent.nn-prev"),
        bin.join(".northnarrow-watchdog.nn-prev"),
    ];
    let (keep_rec, keep_txn, not_ours) = (
        share.join(".a.nn-keep"),
        share.join(".g.nn-keep"),
        share.join("operator-file"),
    );
    for f in prev.iter().chain([&keep_rec, &keep_txn, &not_ours]) {
        fs::write(f, "x").unwrap();
    }
    fs::write(
        txn.join("package-handover.keep-deferred"),
        format!(
            "boot=b\nset=handover\nlink={}\nlink={}\nlink={}/../share/.a.nn-keep\n",
            keep_rec.display(),
            not_ours.display(),
            bin.display()
        ),
    )
    .unwrap();
    fs::write(
        txn.join("t1/keep"),
        format!("{}\n", share.join("g").display()),
    )
    .unwrap();
    fs::write(
        txn.join("package-handover"),
        format!("txn={}\nboot=b\n", txn.join("t1").display()),
    )
    .unwrap();
    let run = |roots: &[&str]| -> String {
        let bpf = dir.join("bpf");
        let _ = fs::remove_dir_all(&bpf);
        fs::create_dir_all(&bpf).unwrap();
        for r in roots {
            fs::create_dir_all(bpf.join(r)).unwrap();
        }
        let script = format!(
            "set -uo pipefail\nBIN_DIR=$1/bin\nUPGRADE_TXN_ROOT=$1/txn\nBPFFS_ROOT=$1/bpf/northnarrow\n\
             log() {{ echo \"uninstall.sh: $*\"; }}\n{}\ndrop_kept_links\necho rc=$?\n",
            block("deploy/uninstall.sh", "kept_links")
        );
        let out = Command::new("bash")
            .arg("-c")
            .arg(script)
            .arg("bash")
            .arg(&dir)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    };
    for roots in [
        &["northnarrow"][..],
        &["northnarrow-handover"][..],
        &["northnarrow-next"][..],
    ] {
        let out = run(roots);
        assert!(
            out.contains("rc=0") && out.contains("stay"),
            "{roots:?}: {out}"
        );
        assert!(
            prev.iter().all(|p| p.exists()) && keep_rec.exists() && keep_txn.exists(),
            "{roots:?}: a set may still name them"
        );
        assert!(txn.join("package-handover").exists() && txn.join("t1").is_dir());
    }
    let out = run(&[]);
    assert!(out.contains("rc=0"), "{out}");
    assert!(prev.iter().all(|p| !p.exists()), "{out}");
    assert!(!keep_rec.exists() && !keep_txn.exists(), "{out}");
    assert!(
        not_ours.exists(),
        "a record's link that is not one of ours stays"
    );
    assert!(
        !txn.join("package-handover").exists()
            && !txn.join("package-handover.keep-deferred").exists()
            && !txn.join("t1").exists(),
        "{out}"
    );
    // its place in the removal: after the binaries, before the purge
    let un = read("deploy/uninstall.sh");
    let at = |n: &str| un.find(n).unwrap_or_else(|| panic!("{n}"));
    assert!(at("log \"removing $BIN_DIR/$b\"") < at("\ndrop_kept_links\n"));
    assert!(
        at("\ndrop_kept_links\n")
            < at("for d in \"$ETC_DIR\" \"$STATE_DIR\" \"$UPGRADE_TXN_ROOT\"")
    );
    // the review of #677 (F3): after the late pin sweep
    assert!(at("\nlate_pin_sweep\n") < at("\ndrop_kept_links\n"));
    assert_eq!(un.matches("\ndrop_kept_links\n").count(), 1);
}

/// Named test (lot 2.4d, the review of #677, F3): a pin root a unit
/// restarted after the stop made again (lot 377) is removed by the late
/// sweep, and the links an upgrade kept go after it — the uninstall's order:
/// before, the kept links were judged first, kept for that root, and never
/// removed.
#[test]
fn the_kept_links_go_after_the_late_pin_sweep() {
    let dir = case_dir("kept-links-late");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(dir.join("txn")).unwrap();
    let prev = bin.join(".northnarrow-agent.nn-prev");
    fs::write(&prev, "x").unwrap();
    let bpf = dir.join("bpf/northnarrow");
    fs::create_dir_all(&bpf).unwrap();
    let un = read("deploy/uninstall.sh");
    let (sweep, kept) = (
        un.find("\nlate_pin_sweep\n").unwrap(),
        un.find("\ndrop_kept_links\n").unwrap(),
    );
    // the two calls in the uninstall's own order
    let calls = if sweep < kept {
        "late_pin_sweep\ndrop_kept_links"
    } else {
        "drop_kept_links\nlate_pin_sweep"
    };
    let script = format!(
        "set -uo pipefail\nBIN_DIR=$1/bin\nUPGRADE_TXN_ROOT=$1/txn\nBPFFS_ROOT=$1/bpf/northnarrow\n\
         log() {{ echo \"uninstall.sh: $*\"; }}\npins_present() {{ [ -e \"$BPFFS_ROOT\" ]; }}\n\
         nn_unit_has_procs() {{ return 1; }}\nremove_pins() {{ rm -rf -- \"$BPFFS_ROOT\"; }}\n\
         {}\n{}\n{calls}\necho rc=$?\n",
        block("deploy/uninstall.sh", "kept_links"),
        block("deploy/uninstall.sh", "late_pin_sweep"),
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .output()
        .unwrap();
    let out =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.contains("rc=0"), "{out}");
    assert!(!bpf.exists(), "the late sweep removed the root: {out}");
    assert!(
        !prev.exists(),
        "the kept link outlived the uninstall: {out}"
    );
}

/// Named test (lot 2.4d; the re-check of #674): the configure step with no
/// transaction of this boot asks the agent's window only from an agent
/// that runs — in a chroot (an image build: systemctl answers every online
/// verb with success and does nothing) none runs and none is started: no
/// window, no key, nothing refused (it refused every chroot install). A
/// start under way (`activating`, unattended-upgrades at boot) is an agent
/// that runs: the window is needed, asked first (it counted as not running
/// and the step failed on its first protected write).
#[test]
fn a_configure_step_in_a_chroot_or_beside_a_starting_agent_asks_the_window_only_of_a_running_one() {
    let dir = pkg_case("pkg-configure-chroot");
    let probe = "UPGRADE=0; pkg_configure_window; echo \"win=$?\"; pkg_resume_units; echo \"res=$? UP=$UPGRADE\"";
    // a chroot: systemctl's is-active answers success, and means nothing
    fs::write(dir.join("chroot"), "").unwrap();
    let (_, out, err) = pkg_run(&dir, "", probe);
    assert!(
        out.contains("win=0") && out.contains("res=0 UP=0"),
        "{out}{err}"
    );
    assert!(!err.contains("needs its window"), "{err}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
    assert!(!calls.contains("open_window"), "{calls}");
    // a host where the agent is activating: refused before anything, the key named
    fs::remove_file(dir.join("chroot")).unwrap();
    fs::write(dir.join("agent-down"), "").unwrap();
    fs::write(dir.join("agent-state"), "activating\n").unwrap();
    let (_, out, err) = pkg_run(&dir, "", "pkg_configure_window; echo \"win=$?\"");
    assert!(
        out.contains("win=1") && err.contains("needs its window"),
        "{out}{err}"
    );
    // with the key, its window is opened
    let (_, out, err) = pkg_run(
        &dir,
        "GRANT_KEY=/k",
        "pkg_configure_window; echo \"win=$?\"",
    );
    assert!(out.contains("win=0"), "{out}{err}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
    assert!(calls.contains("open_window /k"), "{calls}");
    // a failed agent: not running, no window asked
    fs::write(dir.join("agent-state"), "failed\n").unwrap();
    let (_, out, err) = pkg_run(&dir, "", "pkg_configure_window; echo \"win=$?\"");
    assert!(out.contains("win=0"), "{out}{err}");
}

/// `bootstrap_admin_pub` of install.sh on the case's directory: `etc/`
/// (`admin.pub` as `pub_before`, `None`: absent), the key files `keys`
/// already in `root/`, and a stub `nn-admin` that writes a key and appends
/// a public line, or fails (`init_fails`). Returns the status, stderr, the
/// admin.pub after it and the files of `root/` (name and content).
fn bootstrap_admin_pub(
    case: &str,
    pub_before: Option<&str>,
    keys: &[&str],
    init_fails: bool,
    stub_key: Option<&str>,
) -> (bool, String, Option<String>, Vec<(String, String)>) {
    let dir = case_dir(case);
    for d in ["etc", "root", "bin"] {
        fs::create_dir_all(dir.join(d)).unwrap();
    }
    if let Some(p) = pub_before {
        fs::write(dir.join("etc/admin.pub"), p).unwrap();
    }
    for k in keys {
        fs::write(dir.join("root").join(k), format!("old {k}\n")).unwrap();
    }
    let stub = if init_fails {
        "#!/bin/bash\nexit 3\n".to_string()
    } else {
        // `init --priv-out <p> --pub-append <a>`: refuses an existing key
        "#!/bin/bash\n[[ -e $3 ]] && exit 4\necho new-key > \"$3\"\n\
         printf '# nn-admin generated\\n%s\\n' \"${NN_STUB_KEY:-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef}\" >> \"$5\"\n"
            .to_string()
    };
    let nn_admin = dir.join("bin/nn-admin");
    fs::write(&nn_admin, stub).unwrap();
    fs::set_permissions(&nn_admin, fs::Permissions::from_mode(0o755)).unwrap();
    let script = format!(
        "set -euo pipefail\nETC_DIR=\"$1/etc\"\nBIN_DIR=\"$1/bin\"\n\
         ADMIN_KEY_OUT=\"$1/root/northnarrow-admin.key\"\n{}\nbootstrap_admin_pub\n",
        block("deploy/install.sh", "admin_pub_bootstrap")
    );
    let mut cmd = Command::new("bash");
    if let Some(k) = stub_key {
        cmd.env("NN_STUB_KEY", k);
    }
    let out = cmd
        .arg("-c")
        .arg(script)
        .arg("bash")
        .arg(&dir)
        .output()
        .expect("bash runs");
    let mut root: Vec<(String, String)> = fs::read_dir(dir.join("root"))
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                fs::read_to_string(e.path()).unwrap(),
            )
        })
        .collect();
    root.sort();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        fs::read_to_string(dir.join("etc/admin.pub")).ok(),
        root,
    )
}

/// Lot M19 (named): a key file left at the bootstrap key's name by an
/// earlier install (`uninstall.sh --purge` keeps the operator's private
/// key) left a fresh install with NO admin.pub — a WARNING only — and the
/// agent ran with no admin socket: no unlock, no upgrade, no removal (a
/// silent operator lockout, found in the lab on AlmaLinux 9). Now the old
/// file is left untouched and not trusted, a new key goes to the first free
/// `<name>.<n>`, and an install that cannot make an admin.pub (`nn-admin
/// init` failing, an empty one) stops before any unit starts.
#[test]
fn a_fresh_install_never_ends_without_an_admin_pub() {
    const KEY: &str = "northnarrow-admin.key";
    const KEPT: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 unlock\n";
    let key = |n: &str, body: &str| (n.to_string(), body.to_string());
    // a stale key at the name: a new key beside it, admin.pub made
    let (ok, err, admin_pub, root) =
        bootstrap_admin_pub("admin-pub-stale", None, &[KEY], false, None);
    assert!(ok, "{err}");
    let admin_pub = admin_pub.expect("admin.pub made");
    assert!(
        admin_pub.contains("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef unlock,audit-read,telemetry-read,trusted-installer,config-manage"),
        "{admin_pub}"
    );
    assert_eq!(
        root,
        vec![
            key(KEY, "old northnarrow-admin.key\n"),
            key(&format!("{KEY}.1"), "new-key\n")
        ],
        "the stale key untouched, the new one beside it"
    );
    assert!(
        err.contains("NOT trusted") && err.contains(&format!("{KEY}.1")),
        "{err}"
    );
    // `.1` taken too: `.2`
    let (ok, err, _, root) = bootstrap_admin_pub(
        "admin-pub-stale2",
        None,
        &[KEY, &format!("{KEY}.1")],
        false,
        None,
    );
    assert!(ok, "{err}");
    assert!(
        root.contains(&key(&format!("{KEY}.2"), "new-key\n")),
        "{root:?}"
    );
    // no key yet: at the name, as before
    let (ok, err, admin_pub, root) = bootstrap_admin_pub("admin-pub-fresh", None, &[], false, None);
    assert!(ok && admin_pub.is_some(), "{err}");
    assert_eq!(root, vec![key(KEY, "new-key\n")]);
    // nn-admin init failing: refused, nothing to run with
    let (ok, err, admin_pub, _) =
        bootstrap_admin_pub("admin-pub-init-fails", None, &[], true, None);
    assert!(!ok, "an install with no admin.pub must stop: {err}");
    assert!(admin_pub.is_none());
    assert!(
        err.contains("REFUSED") && err.contains("No admin socket"),
        "{err}"
    );
    // an empty admin.pub: refused too, never "already present"
    let (ok, err, _, _) = bootstrap_admin_pub("admin-pub-empty", Some(""), &[], false, None);
    assert!(!ok, "{err}");
    assert!(err.contains("REFUSED"), "{err}");
    // the operator's admin.pub: untouched, no key made
    let (ok, err, admin_pub, root) =
        bootstrap_admin_pub("admin-pub-kept", Some(KEPT), &[KEY], false, None);
    assert!(ok, "{err}");
    assert_eq!(admin_pub.as_deref(), Some(KEPT));
    assert_eq!(root, vec![key(KEY, "old northnarrow-admin.key\n")]);
    // the review of #678 (P3-1): a torn key line (nn-admin init stopped
    // after the write) or an admin.pub of comments only opens no socket:
    // refused, never "ends with an admin key"
    let (ok, err, admin_pub, _) =
        bootstrap_admin_pub("admin-pub-torn", None, &[], false, Some("abcd"));
    assert!(!ok && err.contains("REFUSED"), "{err}");
    // the re-check of #678 (P3): the admin.pub the refused run made is gone
    // — a re-run found it "already present" and went on with a key line
    // whose roles were never written
    assert_eq!(admin_pub, None, "{err}");
    let (ok, err, _, _) =
        bootstrap_admin_pub("admin-pub-comments", Some("# no key\n\n"), &[], false, None);
    assert!(!ok && err.contains("REFUSED"), "{err}");
}

/// Lot M19 (ratchet): every start of the agent by install.sh follows a
/// `durable_sync` — the files it needs at start (admin.pub, the keys, the
/// configs, the units, the manifest, the overlays' signatures) were never
/// synced, and a power loss right after an install could bring one back
/// empty or missing. Also: admin.pub is made before that sync.
#[test]
fn every_agent_start_of_the_installer_follows_a_durable_sync() {
    let text = read("deploy/install.sh");
    let sync_def = text.find("durable_sync() {").expect("durable_sync defined");
    let body = block("deploy/install.sh", "durable_sync");
    assert!(body.contains("sync"), "{body}");
    // the main flow's call, after the definition
    let main_sync = text
        .match_indices("\ndurable_sync\n")
        .map(|(i, _)| i)
        .find(|i| *i > sync_def)
        .expect("the main flow calls durable_sync");
    let bootstrap = text
        .find("\nbootstrap_admin_pub || exit 1\n")
        .expect("the main flow makes admin.pub");
    assert!(bootstrap < main_sync, "admin.pub is made before the sync");
    for start in [
        "if (( HANDOVER )) && ! handover_start_agent; then",
        "    start_units \"${UNITS_TO_RESTART[@]}\"\n    if [[ $MODE == configure ]]",
        "if ! systemctl enable --now northnarrow-agent.service; then",
    ] {
        let at = text
            .find(start)
            .unwrap_or_else(|| panic!("install.sh: no `{start}`"));
        assert!(main_sync < at, "`{start}` before the durable sync");
    }
    // the rollback's restart of the previous version too
    let rollback = section("deploy/install.sh", "txn_rollback() {", "start_units() {");
    let restart = rollback
        .find("start_units \"${UNITS_TO_RESTART[@]}\"")
        .expect("the rollback restarts the units");
    let synced = rollback.find("durable_sync").expect("the rollback syncs");
    assert!(synced < restart, "the rollback syncs before its restart");
}

/// Named test (the merge of #678 into #677): lot M19 fsyncs each file the
/// upgrade's switch renames before its rename (on XFS a rename is
/// journaled before the data written just before it, and a power loss
/// brings the new name back empty). Lot 2.4d's pending manifest, written
/// just before that switch (and before a package's unpack), was renamed
/// with no fsync: the new binaries could come back in place and the
/// pending manifest that vouches for them empty. Its data is on disk
/// before its rename, its directory after (a failed fsync said, never
/// fatal, as M19's); the install manifest that voids it too, before the
/// pending one goes.
#[test]
fn the_pending_manifest_is_on_disk_before_the_binaries_it_vouches_for() {
    let dir = pkg_case("pending-fsync");
    let etc = dir.join("etc");
    fs::create_dir_all(&etc).unwrap();
    fs::write(etc.join("install-manifest.json"), "{\"version\":\"0.1\"}\n").unwrap();
    let pending = etc.join("install-manifest.pending.json");
    // `sync` through fsync_paths' bound, each call with the pending
    // manifest's state at that moment (in place, or not yet)
    let stubs = |sync_rc: u8| {
        format!(
            "ETC_DIR=$T/etc\nNN_PKG_PENDING='{}'\ntimeout() {{ shift; \"$@\"; }}\n\
             sync() {{ c \"sync $* final=$([ -s \"$ETC_DIR/install-manifest.pending.json\" ] && echo y || echo n)\"; return {sync_rc}; }}",
            pkg_pending_value()
        )
    };
    let (rc, out, err) = pkg_run(&dir, &stubs(0), "pkg_pending_manifest; echo rc=$?");
    assert!(
        rc == 0 && out.contains("recorded as pending") && out.contains("rc=0"),
        "{out}{err}"
    );
    assert!(
        fs::metadata(&pending).map(|m| m.len() > 0).unwrap_or(false),
        "{out}{err}"
    );
    let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
    let t = dir.to_string_lossy();
    let data = calls.find(&format!(
        "sync -- {t}/etc/install-manifest.pending.json.nn-new final=n\n"
    ));
    let entry = calls.find(&format!("sync -- {t}/etc final=y\n"));
    assert!(
        matches!((data, entry), (Some(a), Some(b)) if a < b),
        "the data before the rename, the directory after: {calls}"
    );
    // a failed fsync is said; the pending manifest is still written
    fs::remove_file(dir.join("calls")).unwrap();
    let (rc, out, err) = pkg_run(&dir, &stubs(1), "pkg_pending_manifest; echo rc=$?");
    assert!(rc == 0 && out.contains("recorded as pending"), "{out}{err}");
    assert!(err.contains("WARNING — fsync of"), "{err}");
    assert!(fs::metadata(&pending).map(|m| m.len() > 0).unwrap_or(false));
    // the adopted copy: the running agent syncs its own (install_manifest.rs)
    fs::remove_file(dir.join("calls")).unwrap();
    let (rc, out, err) = pkg_run(&dir, &stubs(0), "pkg_pending_manifest adopt; echo rc=$?");
    assert!(rc == 0 && out.contains("rc=0"), "{out}{err}");
    let calls = fs::read_to_string(dir.join("calls")).unwrap_or_default();
    assert!(!calls.contains("sync -- "), "{calls}");

    // the install manifest's rewrite: on disk before its rename, which
    // precedes the pending manifest's removal
    let install = read("deploy/install.sh");
    let wim = &install[install.find("write_install_manifest() {").unwrap()..];
    let wim = &wim[..wim.find("install manifest written to").unwrap()];
    let at = |w: &str| wim.find(w).unwrap_or_else(|| panic!("no `{w}`: {wim}"));
    assert!(
        at("fsync_paths \"$manifest.nn-new\"") < at("mv -fT \"$manifest.nn-new\" \"$manifest\"")
    );
    assert!(
        at("mv -fT \"$manifest.nn-new\" \"$manifest\"")
            < at("rm -f -- \"$ETC_DIR/install-manifest.pending.json\"")
    );
    // fsync_paths is defined before any top-level call of either
    let defined = install
        .find("# >>> fsync_paths")
        .expect("fsync_paths block");
    assert!(
        defined
            < install
                .find("\nwrite_install_manifest\n")
                .expect("the rewrite's call")
    );
    assert!(
        defined
            < install
                .find("# >>> package_handover")
                .expect("package_handover block")
    );
}
