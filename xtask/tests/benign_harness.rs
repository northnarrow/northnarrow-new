//! Lot 2.8a — the benign-workload and fault-injection harness
//! (`deploy/lab/benign/`): its scripts refuse a host that is not a lab
//! guest before they run anything, every scenario is named by the runner,
//! the expected-results file and the README, and the result helper's own
//! cases pass.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const DIR: &str = "deploy/lab/benign";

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

/// A fresh directory under the target dir.
fn case_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("benign-harness")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_exec(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The scenario scripts of the directory: `w-*.sh`, `f-*.sh`, `bench.sh`
/// (the libraries, the runner and the host driver are not scenarios).
fn scenarios() -> BTreeSet<String> {
    let found: BTreeSet<String> = fs::read_dir(repo_root().join(DIR))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| {
            n.ends_with(".sh") && (n.starts_with("w-") || n.starts_with("f-") || n == "bench.sh")
        })
        .map(|n| n.trim_end_matches(".sh").to_string())
        .collect();
    assert!(found.len() >= 14, "{found:?}");
    found
}

/// Each scenario installs and removes packages, kills the agent, moves the
/// clock or mounts over the agent's state: on a host that is not a lab
/// guest (no cloud-init marker) it must stop with exit 2 before any
/// program runs — whatever NN_TEST_DISPOSABLE_HOST says unless it is `1`.
#[test]
fn every_benign_scenario_refuses_a_host_that_is_not_a_lab_guest() {
    if Path::new("/var/lib/nn-lab-provisioned").exists() {
        eprintln!("SKIP: this host is an nn-lab guest");
        return;
    }
    let dir = case_dir("refuse");
    let bin = dir.join("bin");
    for tool in [
        "sudo",
        "systemctl",
        "systemd-run",
        "timedatectl",
        "date",
        "apt-get",
        "dnf",
        "dpkg-query",
        "rpm",
        "readlink",
        "mktemp",
        "id",
        "rm",
        "mkdir",
        "mount",
        "umount",
        "losetup",
        "python3",
        "podman",
        "docker",
        "script",
        "setsid",
        "cc",
    ] {
        write_exec(
            &bin.join(tool),
            &format!("#!/bin/bash\necho {tool} >> \"$CALLS\"\n"),
        );
    }
    let path = bin.display().to_string();
    let calls = dir.join("calls");
    for s in scenarios() {
        let args: &[&str] = match s.as_str() {
            "f-upgrade-n2" => &["/nonexistent"],
            "f-reboot-upgrade" => &["start", "/nonexistent"],
            _ => &[],
        };
        for opt_in in [None, Some("0"), Some("yes"), Some("")] {
            let _ = fs::remove_file(&calls);
            let mut cmd = Command::new("/bin/bash");
            cmd.arg(repo_root().join(DIR).join(format!("{s}.sh")))
                .args(args)
                .env("PATH", &path)
                .env("CALLS", &calls)
                .env("HOME", &dir)
                .env_remove("NN_TEST_DISPOSABLE_HOST");
            if let Some(v) = opt_in {
                cmd.env("NN_TEST_DISPOSABLE_HOST", v);
            }
            let out = cmd.output().unwrap();
            assert_eq!(out.status.code(), Some(2), "{s} {opt_in:?}: {}", text(&out));
            assert!(
                text(&out).contains("refusing to run"),
                "{s}: {}",
                text(&out)
            );
            assert!(
                !calls.exists(),
                "{s} {opt_in:?}: ran {:?}",
                fs::read_to_string(&calls)
            );
        }
    }
}

/// A scenario added to the directory is run, held to an expectation and
/// documented: the runner's lists (or the host driver, for the two upgrade
/// faults), `expected.tsv` and the README's table name the same set.
#[test]
fn every_benign_scenario_is_run_expected_and_documented() {
    let want = scenarios();
    let expected: BTreeSet<String> = read(&format!("{DIR}/expected.tsv"))
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').next().unwrap().to_string())
        .collect();
    assert_eq!(expected, want, "expected.tsv");
    let readme: BTreeSet<String> = read(&format!("{DIR}/README.md"))
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split_once(".sh`"))
        .map(|(n, _)| n.to_string())
        .filter(|n| want.contains(n) || n.starts_with("w-") || n.starts_with("f-"))
        .collect();
    assert_eq!(readme, want, "the README's table");
    let run = read(&format!("{DIR}/run.sh"));
    let host = read(&format!("{DIR}/host-run.sh"));
    let list = |name: &str| -> Vec<String> {
        let line = run
            .lines()
            .find(|l| l.starts_with(&format!("{name}=\"")))
            .unwrap_or_else(|| panic!("run.sh: no {name}= line"));
        line[name.len() + 2..line.len() - 1]
            .split_whitespace()
            .map(str::to_string)
            .collect()
    };
    let mut ran: BTreeSet<String> = list("WORKLOADS").into_iter().collect();
    ran.extend(list("FAULTS"));
    assert!(
        run.contains("list+=($WORKLOADS $FAULTS bench)"),
        "run.sh all"
    );
    ran.insert("bench".to_string());
    for s in ["f-upgrade-n2", "f-reboot-upgrade"] {
        assert!(
            host.contains(&format!("deploy/lab/benign/{s}.sh")),
            "host-run.sh runs {s}"
        );
        ran.insert(s.to_string());
    }
    assert_eq!(ran, want, "the runner and the host driver");
}

/// The result helper's parsers and verdict (percentiles, a counter reset by
/// an agent restart, drops by ring and queue, false positives by kind with
/// their rule — the would-have responses from the actions chain — health,
/// the expectation's allow-list), offline.
#[test]
fn the_benign_result_helper_passes_its_own_cases() {
    let out = Command::new("python3")
        .arg("-I")
        .arg(repo_root().join(DIR).join("benign.py"))
        .arg("--selftest")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("selftest: ok"), "{}", text(&out));
}
