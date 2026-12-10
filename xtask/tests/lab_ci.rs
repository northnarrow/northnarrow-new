//! The CI VM gate (Wave 4 Phase 2.1, lab PR 227). `.github/workflows/lab-vm.yml`
//! runs `deploy/lab/nn-lab.sh test-ignored` in one KVM guest per matrix entry
//! on GitHub-hosted runners, nn-lab.sh has a CI mode for it (NN_LAB_CI=1), and
//! `cargo xtask gate-summary` / `gate-report` judge and report the run, with
//! the expected failures of `deploy/lab/expected-failures.tsv` shown, never
//! dropped. The workflow cannot run here: these tests check what it says —
//! the trees that start it, the matrix, the token and the pins, the policy
//! (informational on a pull request, the gate at night, "skipped: no KVM"),
//! the bounds, KVM, the image cache, the order of the steps and the evidence
//! it keeps — and run what can run locally. Offline: committed files, `bash`
//! (`-n` on the lab scripts and the workflow's steps; nn-lab.sh's CI
//! switches), `ssh -G`, the xtask binary on synthetic logs, the download
//! self-test when GnuPG is present. No guest, nothing privileged, nothing written outside the
//! target directory (the self-test's own temporary directory aside).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod support;

const WORKFLOW: &str = ".github/workflows/lab-vm.yml";
const NN_LAB: &str = "deploy/lab/nn-lab.sh";
const EXPECTED: &str = "deploy/lab/expected-failures.tsv";
const XTASK: &str = env!("CARGO_BIN_EXE_xtask");

/// The guests a pull request runs, and those the nightly and a dispatch run.
const PR_GUESTS: [&str; 2] = ["ubuntu2404", "ubuntu2204"];
const NIGHTLY_GUESTS: [&str; 6] = [
    "ubuntu2404",
    "ubuntu2204",
    "debian12",
    "debian13",
    "ubuntu2604",
    "alma9",
];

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

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn case_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("lab-ci")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tool: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

type Yaml = support::yaml::Value;

fn workflow() -> Yaml {
    support::yaml::from_str(&read(WORKFLOW)).unwrap_or_else(|e| panic!("{WORKFLOW}: {e}"))
}

fn str_of<'a>(v: &'a Yaml, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

/// The one job of the workflow.
fn job() -> Yaml {
    let wf = workflow();
    let jobs = wf
        .get("jobs")
        .and_then(|j| j.as_mapping())
        .expect("lab-vm.yml has jobs");
    assert_eq!(
        jobs.len(),
        1,
        "{WORKFLOW}: one job, one guest per matrix entry"
    );
    jobs.values().next().unwrap().clone()
}

fn steps() -> Vec<Yaml> {
    job()
        .get("steps")
        .and_then(|s| s.as_sequence())
        .cloned()
        .expect("the job has steps")
}

fn run_of(step: &Yaml) -> &str {
    str_of(step, "run").unwrap_or("")
}

/// The index of the one step whose `run:` contains `needle`.
fn step_running(steps: &[Yaml], needle: &str) -> usize {
    let found: Vec<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| run_of(s).contains(needle))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        found.len(),
        1,
        "{WORKFLOW}: one step runs `{needle}`, found {found:?}"
    );
    found[0]
}

fn step_using(steps: &[Yaml], action: &str) -> Vec<usize> {
    steps
        .iter()
        .enumerate()
        .filter(|(_, s)| str_of(s, "uses").is_some_and(|u| u.starts_with(&format!("{action}@"))))
        .map(|(i, _)| i)
        .collect()
}

// ── which pull requests start it ──────────────────────────────────────────

/// `a/b/../c` → `a/c`; None when it leaves the repository.
fn normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    Some(out)
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The repository paths the privileged suites are built or run from: the
/// workspace members (`cargo metadata`, lab PR 239), the eBPF crate xtask
/// builds, the `[patch]` paths, every file a member embeds or reads from
/// outside itself (`include_str!`/`include_bytes!` relative to the file,
/// or `env!("NN_REPO_ROOT")` and the path after it, R00), the top-level
/// trees the members' code and tests read (`.join("configs")`,
/// `"/../configs"`; xtask's aside), the toolchain and the lockfile, the lab
/// script and the workflow.
fn trees_the_suites_need() -> BTreeSet<String> {
    let root = repo_root();
    let cargo = read("Cargo.toml");
    let members: Vec<String> = support::members().into_iter().map(|m| m.dir).collect();
    let mut need: BTreeSet<String> = members.iter().cloned().collect();
    need.insert("agent-ebpf".to_string());
    // the path dependencies of a `[patch.*]` section (none today)
    let mut in_patch = false;
    for line in cargo.lines() {
        let t = line.trim_start();
        if t.starts_with('[') {
            in_patch = t.starts_with("[patch.");
        } else if in_patch {
            if let Some(rest) = line.split("path = \"").nth(1) {
                need.insert(rest.split('"').next().unwrap().to_string());
            }
        }
    }
    for m in &members {
        let krate = root.join(m);
        let mut files = Vec::new();
        rs_files(&krate, &mut files);
        for f in files {
            let src = fs::read_to_string(&f).unwrap();
            for marker in ["include_str!(\"", "include_bytes!(\""] {
                for piece in src.split(marker).skip(1) {
                    let rel = piece.split('"').next().unwrap();
                    let target = normalize(&f.parent().unwrap().join(rel)).unwrap();
                    if !target.starts_with(&krate) {
                        let r = target.strip_prefix(&root).unwrap().display().to_string();
                        need.insert(r);
                    }
                }
            }
            // `concat!(env!("NN_REPO_ROOT"), "/configs/…")`, over lines too
            for piece in src.split("env!(\"NN_REPO_ROOT\")").skip(1) {
                let rest = piece.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
                let Some(lit) = rest.strip_prefix("\"/") else {
                    continue;
                };
                let rel = lit.split('"').next().unwrap().trim_end_matches('/');
                let target = normalize(Path::new(rel)).unwrap();
                if !rel.is_empty() && !target.starts_with(m) {
                    need.insert(target.display().to_string());
                }
            }
        }
    }
    let top: BTreeSet<String> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with('.') && n != "target")
        .collect();
    // xtask's own reads stay out: its tests run on the host (the `test`
    // job), never in a guest
    for m in members.iter().filter(|m| *m != "xtask") {
        let mut files = Vec::new();
        rs_files(&root.join(m), &mut files);
        for f in files {
            let src = fs::read_to_string(&f).unwrap();
            for t in &top {
                if src.contains(&format!(".join(\"{t}\")"))
                    || src.contains(&format!(".join(\"{t}/"))
                    || src.contains(&format!("\"/../{t}\""))
                    || src.contains(&format!("\"/../{t}/"))
                {
                    need.insert(t.clone());
                }
            }
        }
    }
    for f in [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        ".cargo/config.toml",
        NN_LAB,
        WORKFLOW,
    ] {
        need.insert(f.to_string());
    }
    // the trees the gate was asked to cover, whatever the scan finds
    for t in ["agent", "agent-ebpf", "common", "watchdog", "deploy"] {
        need.insert(t.to_string());
    }
    need
}

fn pr_paths() -> Vec<String> {
    let wf = workflow();
    let pr = wf
        .get("on")
        .and_then(|o| o.get("pull_request"))
        .expect("lab-vm.yml runs on pull_request");
    assert!(
        pr.get("paths-ignore").is_none(),
        "{WORKFLOW}: paths, not paths-ignore"
    );
    pr.get("paths")
        .and_then(|p| p.as_sequence())
        .expect("pull_request has paths")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

/// A GitHub path filter of the two shapes used here: `dir/**` or a file.
fn filter_matches(filter: &str, path: &str) -> bool {
    match filter.strip_suffix("/**") {
        Some(dir) => path == dir || path.starts_with(&format!("{dir}/")),
        None => filter == path,
    }
}

/// A pull request that touches anything the privileged suites are built or
/// run from starts the gate; a filter list written by hand would miss the
/// next embedded file or the next crate. The list is derived from the
/// repository (members, include_str!, the trees the tests read) and every
/// entry must be covered; no negation can take one back.
#[test]
fn lab_vm_runs_on_every_tree_the_privileged_suites_are_built_from() {
    let paths = pr_paths();
    assert!(
        paths.iter().all(|p| !p.starts_with('!')),
        "{WORKFLOW}: no negated path filter: {paths:?}"
    );
    for p in &paths {
        assert!(
            p.ends_with("/**") || !p.contains('*'),
            "{WORKFLOW}: `{p}`: `dir/**` or a file"
        );
        let base = p.trim_end_matches("/**");
        assert!(
            repo_root().join(base).exists(),
            "{WORKFLOW}: the filter `{p}` names nothing in the repository"
        );
    }
    let need = trees_the_suites_need();
    assert!(need.len() > 15, "{need:?}");
    let missing: Vec<&String> = need
        .iter()
        .filter(|n| !paths.iter().any(|f| filter_matches(f, n)))
        .collect();
    assert!(
        missing.is_empty(),
        "{WORKFLOW}: no path filter covers {missing:?} (the privileged suites are built or run from them)"
    );
    // and the scan found what the suites are known to embed or read
    for known in [
        "configs",
        "deploy/systemd/northnarrow-agent.service",
        "docs/operator/COMBAT_RECOVERY.md",
    ] {
        assert!(need.contains(known), "the scan lost `{known}`: {need:?}");
    }
}

/// The two JSON lists of the matrix expression: (pull_request, otherwise).
fn matrix_lists() -> (Vec<String>, Vec<String>) {
    let j = job();
    let expr = j
        .get("strategy")
        .and_then(|s| s.get("matrix"))
        .and_then(|m| str_of(m, "distro"))
        .expect("strategy.matrix.distro is an expression")
        .to_string();
    let lists: Vec<Vec<String>> = expr
        .split('\'')
        .filter(|p| p.trim_start().starts_with('['))
        .map(|p| serde_json::from_str(p).unwrap_or_else(|e| panic!("{p}: {e}")))
        .collect();
    assert_eq!(lists.len(), 2, "{expr}");
    let pr_first = expr
        .find("github.event_name == 'pull_request' &&")
        .expect(&expr);
    let first_list = expr.find("'[").unwrap();
    assert!(
        pr_first < first_list,
        "the first list is the pull request's: {expr}"
    );
    assert!(expr.contains("fromJSON("), "{expr}");
    (lists[0].clone(), lists[1].clone())
}

/// Ubuntu 24.04 and 22.04 on a pull request; the lab's four guests,
/// Ubuntu 26.04 (lab PR 229: the runners' release, uutils coreutils) and
/// AlmaLinux 9 (lot 1.10: the RHEL family, SELinux enforcing) at night and
/// on a dispatch; nothing else starts it. Every guest is one nn-lab.sh
/// knows, one job each, and a failing guest does not cancel the others.
#[test]
fn lab_vm_matrix_two_ubuntu_kernels_on_prs_six_guests_nightly() {
    let (pr, nightly) = matrix_lists();
    assert_eq!(pr, PR_GUESTS);
    assert_eq!(nightly, NIGHTLY_GUESTS);
    let nn_lab = read(NN_LAB);
    for d in &nightly {
        assert!(
            nn_lab.contains(&format!("\n    {d})\n")),
            "{d}: not a guest of {NN_LAB}"
        );
    }
    let wf = workflow();
    let on = wf.get("on").and_then(|o| o.as_mapping()).expect("on:");
    let triggers: BTreeSet<&str> = on.keys().filter_map(|k| k.as_str()).collect();
    assert_eq!(
        triggers,
        BTreeSet::from(["pull_request", "schedule", "workflow_dispatch"])
    );
    let pr_on = wf.get("on").unwrap().get("pull_request").unwrap();
    assert_eq!(
        pr_on
            .get("branches")
            .and_then(|b| b.as_sequence())
            .map(|b| b.len()),
        Some(1)
    );
    assert!(
        wf.get("on")
            .unwrap()
            .get("schedule")
            .and_then(|s| s.as_sequence())
            .is_some_and(|s| s.iter().any(|e| str_of(e, "cron").is_some()))
    );
    let j = job();
    assert_eq!(str_of(&j, "runs-on"), Some("ubuntu-24.04"));
    assert_eq!(
        j.get("strategy")
            .and_then(|s| s.get("fail-fast"))
            .and_then(|f| f.as_bool()),
        Some(false)
    );
    let env = j.get("env").expect("job env");
    assert_eq!(str_of(env, "NN_LAB_CI"), Some("1"));
    assert_eq!(str_of(env, "NN_LAB_ACCEL"), Some("kvm"));
    assert_eq!(str_of(env, "NN_LAB_DISTRO"), Some("${{ matrix.distro }}"));
}

/// `owner/repo@<40 hex> # vX.Y.Z` of every `uses:` line.
fn uses_lines(text: &str) -> Vec<(String, String, String)> {
    text.lines()
        .filter_map(|l| {
            let t = l.trim_start().trim_start_matches("- ").trim_start();
            let rest = t.strip_prefix("uses:")?.trim();
            let (value, comment) = rest.split_once(" # ").unwrap_or((rest, ""));
            let (name, sha) = value.split_once('@').unwrap_or((value, ""));
            Some((
                name.to_string(),
                sha.to_string(),
                comment.trim().to_string(),
            ))
        })
        .collect()
}

/// External audit SUP-002, SUP-003, SUP-004 for this workflow: a read-only
/// token and nothing more, never handed to a step or left in .git/config;
/// every action pinned by commit SHA with its version, at the SHA the
/// repository's other workflows pin (actions/cache/restore and /save are
/// actions/cache's); and after the host build of the dependency tree, the
/// credential check of release.yml, before a guest gets anything. (Every
/// cargo call being --locked is supply_chain.rs's, for every workflow.)
#[test]
fn lab_vm_is_least_privilege_and_pinned() {
    let wf = workflow();
    let perms = wf
        .get("permissions")
        .and_then(|p| p.as_mapping())
        .expect("top-level permissions");
    assert_eq!(perms.len(), 1, "{perms:?}");
    assert_eq!(
        str_of(wf.get("permissions").unwrap(), "contents"),
        Some("read")
    );
    assert!(
        job().get("permissions").is_none(),
        "the job asks for nothing more"
    );

    let text = read(WORKFLOW);
    let code: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in [
        "secrets.",
        "github.token",
        "GITHUB_TOKEN",
        "id-token",
        "write-all",
    ] {
        assert!(!code.contains(banned), "{WORKFLOW}: `{banned}`");
    }

    let mut others = String::new();
    for f in fs::read_dir(repo_root().join(".github/workflows")).unwrap() {
        let p = f.unwrap().path();
        if p.file_name().is_some_and(|n| n != "lab-vm.yml") {
            others.push_str(&fs::read_to_string(&p).unwrap());
        }
    }
    let pinned_elsewhere: BTreeSet<(String, String)> = uses_lines(&others)
        .into_iter()
        .map(|(n, s, _)| (n, s))
        .collect();
    let uses = uses_lines(&text);
    assert!(uses.len() >= 5, "{uses:?}");
    for (name, sha, comment) in &uses {
        assert!(
            sha.len() == 40
                && sha
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "{name}: pinned by a 40-hex commit SHA, not `{sha}`"
        );
        let v = comment.strip_prefix('v').unwrap_or("");
        assert!(
            v.split('.').count() == 3 && v.split('.').all(|p| p.parse::<u32>().is_ok()),
            "{name}@{sha}: `# vX.Y.Z` comment, not `{comment}`"
        );
        let base: String = name.splitn(3, '/').take(2).collect::<Vec<_>>().join("/");
        assert!(
            pinned_elsewhere.contains(&(base.clone(), sha.clone())),
            "{name}@{sha}: not the SHA the other workflows pin for {base}"
        );
    }

    let steps = steps();
    for i in step_using(&steps, "actions/checkout") {
        let persist = steps[i]
            .get("with")
            .and_then(|w| w.get("persist-credentials"));
        assert_eq!(persist.and_then(|p| p.as_bool()), Some(false));
    }
    let host = step_running(&steps, "cargo --locked xtask build-ebpf --locked");
    let check = step_running(&steps, "extraheader");
    assert!(run_of(&steps[check]).contains("ACTIONS_ID_TOKEN_REQUEST_URL"));
    let up = step_running(&steps, "deploy/lab/nn-lab.sh up");
    assert!(
        host < check && check < up,
        "the credential check follows the host build, before the guest"
    );
}

/// Hosted jobs stop at 6 h: the job has a bound below it, and every step
/// that builds, boots or waits has its own, so one that hangs leaves time
/// for the summary and the evidence. A newer push supersedes a pull
/// request's run; the nightly is never cancelled.
#[test]
fn lab_vm_bounds_every_step_and_the_job() {
    let j = job();
    let t = j
        .get("timeout-minutes")
        .and_then(|t| t.as_u64())
        .expect("job timeout-minutes");
    assert!((60..360).contains(&t), "job timeout {t}");
    let steps = steps();
    let mut sum = 0;
    for s in &steps {
        let run = run_of(s);
        if run.contains("nn-lab.sh") || run.contains("cargo ") || run.contains("apt-get") {
            let st = s
                .get("timeout-minutes")
                .and_then(|t| t.as_u64())
                .unwrap_or_else(|| {
                    panic!(
                        "{WORKFLOW}: no timeout-minutes on `{}`",
                        str_of(s, "name").unwrap_or(run)
                    )
                });
            assert!(st < t, "a step bound {st} not below the job's {t}");
            sum += st;
        }
    }
    assert!(sum > 0);
    let wf = workflow();
    let c = wf.get("concurrency").expect("concurrency");
    let group = str_of(c, "group").unwrap();
    assert!(
        group.contains("github.event.pull_request.number"),
        "{group}"
    );
    assert!(group.contains("github.event_name"), "{group}");
    let cancel = str_of(c, "cancel-in-progress").unwrap();
    assert!(
        cancel.contains("github.event_name == 'pull_request'"),
        "{cancel}"
    );
}

/// /dev/kvm opened the way GitHub documents (a udev rule), its use checked
/// before anything else needs it, the documentation cited; QEMU and the
/// image tools installed.
#[test]
fn lab_vm_opens_kvm_the_documented_way_before_the_guest() {
    let steps = steps();
    let kvm = step_running(&steps, "/etc/udev/rules.d/99-kvm4all.rules");
    let run = run_of(&steps[kvm]);
    for want in [
        r#"KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm""#,
        "udevadm control --reload-rules",
        "udevadm trigger --name-match=kvm",
        "-w /dev/kvm",
        "available=true",
    ] {
        assert!(run.contains(want), "the KVM step lacks `{want}`:\n{run}");
    }
    let text = read(WORKFLOW);
    for cite in [
        "https://docs.github.com/en/actions/reference/runners/github-hosted-runners",
        "https://github.blog/changelog/2023-02-23-hardware-accelerated-android-virtualization",
        "https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization",
    ] {
        assert!(text.contains(cite), "{WORKFLOW}: cite {cite}");
    }
    let apt = step_running(&steps, "apt-get install");
    for pkg in [
        "qemu-system-x86",
        "qemu-utils",
        "cloud-image-utils",
        "gpgv",
        "rsync",
    ] {
        assert!(run_of(&steps[apt]).contains(pkg), "{pkg} not installed");
    }
    let image = step_running(&steps, "nn-lab.sh image-info");
    let up = step_running(&steps, "deploy/lab/nn-lab.sh up");
    assert!(kvm < apt && apt < image && image < up);
}

/// The agreed policy: on a pull request the job is informational (a
/// workflow of its own, `continue-on-error`, never a required check, which
/// is the repository's setting, not this file's); the nightly and a dispatch
/// are the gate. A runner without KVM boots nothing and says "skipped: no
/// KVM" in the job summary, an annotation and the artefact: a pass on a pull
/// request, a failure on the nightly and a dispatch. Every step after the
/// KVM check depends on it; the summary does not run after a skip (that
/// step wrote it) and the evidence is uploaded either way. No
/// `pull_request_target`: a fork's pull request runs with the read-only
/// token and no secret.
#[test]
fn lab_vm_informs_on_pull_requests_and_gates_the_nightly() {
    let j = job();
    assert_eq!(
        str_of(&j, "continue-on-error"),
        Some("${{ github.event_name == 'pull_request' }}")
    );
    // the comments name it to say it is not used; the YAML must not
    let code: String = read(WORKFLOW)
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in ["pull_request_target", "workflow_run"] {
        assert!(!code.contains(banned), "{WORKFLOW}: `{banned}`");
    }
    let wf = workflow();
    let on = wf.get("on").and_then(|o| o.as_mapping()).expect("on:");
    assert!(on.keys().all(|k| {
        k.as_str()
            .is_some_and(|k| ["pull_request", "schedule", "workflow_dispatch"].contains(&k))
    }));
    let steps = steps();
    let kvm = step_running(&steps, "/etc/udev/rules.d/99-kvm4all.rules");
    assert_eq!(str_of(&steps[kvm], "id"), Some("kvm"));
    assert!(
        str_of(&steps[kvm], "if").is_none(),
        "the KVM check always runs"
    );
    let run = run_of(&steps[kvm]);
    let skip = run
        .find("available=false")
        .expect("the KVM check reports no KVM");
    let (found, missing) = run.split_at(skip);
    assert!(found.contains("available=true") && found.contains("exit 0"));
    for want in [
        "skipped: no KVM",
        "$GITHUB_STEP_SUMMARY",
        "$GATE_OUT/skipped-no-kvm.txt",
        "::warning title=lab VM gate skipped: no KVM::",
        "::error title=lab VM gate skipped: no KVM::",
    ] {
        assert!(missing.contains(want), "the no-KVM branch lacks `{want}`");
    }
    let pr = missing
        .find("if [ \"$GITHUB_EVENT_NAME\" = pull_request ]; then")
        .expect("the no-KVM branch tells a pull request apart");
    let rest = &missing[pr..];
    let warn = rest.find("::warning").unwrap();
    let pass = rest.find("exit 0").unwrap();
    let error = rest.find("::error").unwrap();
    assert!(
        warn < pass && pass < error && rest[error..].contains("exit 1"),
        "no KVM: a pass on a pull request, a failure otherwise:\n{rest}"
    );
    // the KVM check comes before anything that costs time
    let free = steps
        .iter()
        .position(|s| run_of(s).contains("sudo rm -rf /usr/share/dotnet"))
        .expect("the disk step");
    assert!(kvm < free);
    let summary = step_running(&steps, "xtask gate-summary");
    let upload = step_using(&steps, "actions/upload-artifact")[0];
    for (i, s) in steps.iter().enumerate().skip(kvm + 1) {
        let cond = str_of(s, "if").unwrap_or("");
        let name = str_of(s, "name").unwrap_or("");
        if i == summary {
            assert_eq!(cond, "always() && steps.kvm.outputs.available != 'false'");
        } else if i == upload {
            assert_eq!(cond, "always()");
        } else {
            assert!(
                cond.starts_with("steps.kvm.outputs.available == 'true'"),
                "step {i} `{name}` runs without KVM: `if: {cond}`"
            );
        }
    }
}

/// The base image is cached under the digest the vendor's list gives now,
/// never restored from another key, checked against that list again once
/// restored (fetch-image), and saved only by main's runs and only when what
/// was verified is the image the key names.
#[test]
fn lab_vm_caches_only_images_it_verified() {
    let steps = steps();
    for action in [
        "actions/cache",
        "actions/cache/restore",
        "actions/cache/save",
    ] {
        for i in step_using(&steps, action) {
            assert!(
                steps[i]
                    .get("with")
                    .and_then(|w| w.get("restore-keys"))
                    .is_none(),
                "{WORKFLOW}: no restore-keys ({action})"
            );
        }
    }
    let image = step_running(&steps, "nn-lab.sh image-info");
    assert_eq!(str_of(&steps[image], "id"), Some("image"));
    assert!(run_of(&steps[image]).contains("$GITHUB_OUTPUT"));
    let restore = step_using(&steps, "actions/cache/restore");
    let save = step_using(&steps, "actions/cache/save");
    assert_eq!((restore.len(), save.len()), (1, 1));
    let (restore, save) = (restore[0], save[0]);
    let key = |i: usize| {
        str_of(steps[i].get("with").unwrap(), "key")
            .unwrap()
            .to_string()
    };
    let path = |i: usize| {
        str_of(steps[i].get("with").unwrap(), "path")
            .unwrap()
            .to_string()
    };
    assert_eq!(key(restore), key(save));
    for part in [
        "matrix.distro",
        "steps.image.outputs.algo",
        "steps.image.outputs.digest",
    ] {
        assert!(key(restore).contains(part), "{}", key(restore));
    }
    assert_eq!(path(restore), "${{ steps.image.outputs.path }}");
    assert_eq!(path(save), path(restore));
    let fetch = step_running(&steps, "nn-lab.sh fetch-image");
    assert_eq!(str_of(&steps[fetch], "id"), Some("fetch"));
    let up = step_running(&steps, "deploy/lab/nn-lab.sh up");
    assert!(image < restore && restore < fetch && fetch < save && save < up);
    let cond = str_of(&steps[save], "if").unwrap();
    for want in [
        "github.ref == 'refs/heads/main'",
        "steps.image-cache.outputs.cache-hit != 'true'",
        "steps.fetch.outputs.digest == steps.image.outputs.digest",
    ] {
        assert!(cond.contains(want), "save condition lacks `{want}`: {cond}");
    }
    let keys = step_using(&steps, "actions/cache");
    assert_eq!(keys.len(), 1);
    assert!(key(keys[0]).contains("hashFiles('deploy/lab/lib/verify-download.sh')"));
    assert!(
        keys[0] < image,
        "the pinned key is restored before the list is checked"
    );
}

/// up → sync → build → install → test-ignored, one step each; the gate's
/// verdict is the summary step's (always run, every earlier step's outcome
/// passed to it), and the evidence is uploaded whatever happened, last.
#[test]
fn lab_vm_runs_the_gate_in_order_and_keeps_its_evidence() {
    let steps = steps();
    let order: Vec<usize> = ["up", "sync", "build", "install", "test-ignored"]
        .iter()
        .map(|c| step_running(&steps, &format!("deploy/lab/nn-lab.sh {c}")))
        .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
    let gate = run_of(&steps[order[4]]);
    for want in [
        "tee \"$GATE_OUT/gate.log\"",
        "PIPESTATUS[0]",
        "gate.rc",
        "uname -r",
        "exit 0",
    ] {
        assert!(gate.contains(want), "test-ignored step lacks `{want}`");
    }
    let summary = step_running(&steps, "xtask gate-summary");
    assert!(summary > order[4]);
    let s = &steps[summary];
    assert_eq!(
        str_of(s, "if"),
        Some("always() && steps.kvm.outputs.available != 'false'")
    );
    let run = run_of(s);
    for want in [
        "cargo --locked xtask gate-summary --locked",
        "--distro \"$NN_LAB_DISTRO\"",
        "--json \"$GATE_OUT/gate-summary.json\"",
        "$GITHUB_STEP_SUMMARY",
        "exit \"$status\"",
        "serial.log",
    ] {
        assert!(run.contains(want), "summary step lacks `{want}`");
    }
    let outcomes = str_of(s.get("env").unwrap(), "OUTCOMES").unwrap();
    for (i, st) in steps.iter().enumerate().take(summary) {
        if let (Some(id), Some(_)) = (str_of(st, "id"), st.get("run")) {
            assert!(
                outcomes.contains(&format!("=${{{{ steps.{id}.outcome }}}}")),
                "step {i} `{id}`: its outcome is not passed to gate-summary"
            );
        }
    }
    let upload = step_using(&steps, "actions/upload-artifact");
    assert_eq!(upload, vec![steps.len() - 1], "the upload is the last step");
    let u = &steps[upload[0]];
    assert_eq!(str_of(u, "if"), Some("always()"));
    let with = u.get("with").unwrap();
    assert!(
        str_of(with, "name")
            .unwrap()
            .contains("${{ matrix.distro }}")
    );
    assert_eq!(str_of(with, "path"), Some("${{ env.GATE_OUT }}/"));
    // the guest's user-data and seed (its private host key) stay on the runner
    for (i, st) in steps.iter().enumerate() {
        let r = run_of(st);
        assert!(
            !r.contains("user-data") && !r.contains("seed.iso"),
            "step {i} touches the guest's seed"
        );
    }
}

/// Lot 332: the verifier's headroom is gated on every guest the workflow
/// boots (the nightly's five kernels, 5.15 included): `nn-lab.sh
/// verifier-check` runs after the build and before the install, its report
/// kept with the evidence, its verdict line in the job summary and as the
/// error of a failing step; the step does not stop the suites
/// (`continue-on-error`), and its outcome reaches the gate summary, which
/// fails the job on it. The check itself fails above 900,000 processed
/// instructions or on a program it could not measure.
/// The days of the week a cron field names (`*`, `n`, `a-b`, comma lists).
fn cron_days(field: &str) -> Vec<u32> {
    field
        .split(',')
        .flat_map(|part| -> Vec<u32> {
            if part == "*" {
                return (0..7).collect();
            }
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            let (a, b): (u32, u32) = (a.parse().expect(part), b.parse().expect(part));
            (a..=b).collect()
        })
        .collect()
}

/// Lot 2.8b (the review of #681): the weekly anti-tamper step keys on
/// Sunday's own cron entry (`github.event.schedule`), not on the wall clock
/// at the step's start — a nightly queued for hours ran past midnight and
/// the week was skipped with no word. One nightly a day at one time (the
/// entries split the week, none shared), the step informational (no id,
/// `continue-on-error`) and on Ubuntu 24.04 only.
#[test]
fn lab_vm_runs_the_tamper_suite_on_sundays_own_schedule_entry() {
    let wf = workflow();
    let crons: Vec<String> = wf
        .get("on")
        .and_then(|o| o.get("schedule"))
        .and_then(|s| s.as_sequence())
        .expect("on.schedule")
        .iter()
        .filter_map(|e| str_of(e, "cron").map(str::to_string))
        .collect();
    let mut days = Vec::new();
    for c in &crons {
        let f: Vec<&str> = c.split_whitespace().collect();
        assert_eq!(f.len(), 5, "{WORKFLOW}: cron `{c}`");
        assert_eq!(
            f[..4],
            ["17", "1", "*", "*"],
            "{WORKFLOW}: `{c}`: the nightly's time, every day of the month"
        );
        days.extend(cron_days(f[4]));
    }
    days.sort_unstable();
    assert_eq!(
        days,
        (0..7).collect::<Vec<u32>>(),
        "{WORKFLOW}: every day of the week once: {crons:?}"
    );
    let sunday = crons
        .iter()
        .find(|c| cron_days(c.split_whitespace().nth(4).unwrap()) == [0])
        .expect("an entry of Sunday's own");
    let steps = steps();
    let s = &steps[step_running(&steps, "nn-lab.sh tamper-check")];
    let cond = str_of(s, "if").unwrap_or("");
    for want in [
        format!("github.event.schedule == '{sunday}'"),
        "github.event_name == 'schedule'".to_string(),
        "matrix.distro == 'ubuntu2404'".to_string(),
    ] {
        assert!(
            cond.contains(&want),
            "{WORKFLOW}: the tamper step's `if` lacks `{want}`: {cond}"
        );
    }
    assert!(
        str_of(s, "id").is_none(),
        "informational: no id, the gate's verdict stays the suites'"
    );
    assert_eq!(
        s.get("continue-on-error").and_then(|c| c.as_bool()),
        Some(true)
    );
    assert!(
        !run_of(s).contains("date "),
        "keyed on the trigger, never on the clock"
    );
}

#[test]
fn lab_vm_gates_the_verifier_headroom_of_every_program() {
    let steps = steps();
    let vc = step_running(&steps, "deploy/lab/nn-lab.sh verifier-check");
    let build = step_running(&steps, "deploy/lab/nn-lab.sh build");
    let install = step_running(&steps, "deploy/lab/nn-lab.sh install");
    assert!(build < vc && vc < install, "{build} {vc} {install}");
    let s = &steps[vc];
    assert_eq!(str_of(s, "id"), Some("verifier"));
    assert_eq!(
        str_of(s, "if"),
        Some("steps.kvm.outputs.available == 'true'")
    );
    assert_eq!(
        s.get("continue-on-error").and_then(|v| v.as_bool()),
        Some(true),
        "the suites still run after a failed headroom"
    );
    let run = run_of(s);
    for want in [
        "tee \"$GATE_OUT/verifier-check.md\"",
        "PIPESTATUS[0]",
        "'^== verifier headroom '",
        "'^== verifier-check '",
        "$GITHUB_STEP_SUMMARY",
        "::error title=verifier headroom",
        "exit 1",
    ] {
        assert!(run.contains(want), "the verifier step lacks `{want}`");
    }
    let summary = step_running(&steps, "xtask gate-summary");
    let outcomes = str_of(steps[summary].get("env").unwrap(), "OUTCOMES").unwrap();
    assert!(outcomes.contains("verifier-check=${{ steps.verifier.outcome }}"));
    // what the step reads is what the check prints, and the budget is the
    // lot's
    let vc_src = read("crates/nn-linux/src/verifier_headroom.rs");
    assert!(vc_src.contains("pub const HEADROOM_BUDGET: u32 = 900_000;"));
    assert!(vc_src.contains("\"== verifier headroom {kernel}: FAIL — {}\""));
    assert!(
        vc_src.contains(
            "\"== verifier headroom {kernel}: OK — every program within {} ({highest})\""
        )
    );
    let check = read("crates/nn-linux/src/verifier_check.rs");
    assert!(check.contains("Ok(failures.is_empty() && verdict.passes())"));
    // the gate judges every loaded program the agent needs (the probes and
    // the optional programs aside), with the kprobe's count where the
    // program info has none
    let flat_check = check.split_whitespace().collect::<Vec<_>>().join(" ");
    for want in [
        ".filter(|r| r.optional.is_none())",
        "info: *verified, kprobe: *kprobe,",
        "let verdict = verifier_headroom::judge(&measured, budget);",
        // the review of #551 (F3): a load's line is the one with its
        // program's tag, not only its 15-byte name, and a probe whose pid
        // filter cannot be set is no probe (a foreign loader's line could
        // be taken for ours)
        "*kprobe = tag.and_then(|t| p.count(&name, t));",
        "tag: info.as_ref().map(|i| i.tag()),",
        "write_file( &probe.instance.join(\"set_event_pid\"), &std::process::id().to_string(), ) \
         .map_err(|e| format!(\"the probe's pid filter: {e}\"))?;",
        "p.clear();",
    ] {
        assert!(
            flat_check.contains(want),
            "verifier_check.rs lacks `{want}`"
        );
    }
    assert!(check.contains(
        "\"== verifier-check {kernel}: {} programs, {} OK, {} not counted, {} failing{}\""
    ));
    assert!(vc_src.contains("pub const TOP: usize = 10;"));
    assert!(vc_src.contains("out.push(format!(\"top {TOP} by instructions processed:\"));"));
    assert!(run.contains("top 10 by instructions processed:"));
}

/// The review of #551 (F2): `verifier-check` leaves no tracing instance or
/// kprobe event behind in the guest, even when the agent dies on a panic
/// (release builds abort: no `Drop`) or a signal. nn-lab.sh removes them
/// before the run, in the run's own ssh session as soon as the agent
/// returns, and again from the host after it. The teardown itself runs
/// here against fake tracefs trees: the event disabled, the instance
/// removed, the event deleted by appending to `kprobe_events` (the other
/// events kept), nothing touched where there is no tracefs, exit 0.
#[test]
fn verifier_check_removes_its_probe_after_every_run() {
    let text = read(NN_LAB);
    let start = text.find("# >>> verifier-check-teardown").unwrap();
    let end = text.find("# <<< verifier-check-teardown").unwrap();
    let block = &text[start..end];
    // the names are the agent's
    let check = read("crates/nn-linux/src/verifier_check.rs");
    assert!(check.contains("const KPROBE_GROUP: &str = \"nn_verifier_check\";"));
    assert!(check.contains("const KPROBE_EVENT: &str = \"insn_processed\";"));
    assert!(check.contains(
        "const TRACEFS: [&str; 2] = [\"/sys/kernel/tracing\", \"/sys/kernel/debug/tracing\"];"
    ));
    assert!(block.contains("VC_TRACEFS='/sys/kernel/tracing /sys/kernel/debug/tracing'"));
    // used before, inside and after the run
    let body = &text[text.find("cmd_verifier_check() {").unwrap()..];
    let body = &body[..body.find("\n}\n").unwrap()];
    let run = body
        .find("--verifier-check; vc_rc=\\$?; $teardown </dev/null >/dev/null 2>&1; exit \\$vc_rc\"")
        .unwrap();
    let before = body
        .find("vssh \"$teardown\" </dev/null >/dev/null 2>&1 || true")
        .unwrap();
    let after = body
        .rfind("vssh \"$teardown\" </dev/null >/dev/null 2>&1 \\")
        .unwrap();
    assert!(
        before < run && run < after,
        "teardown before, in and after the run"
    );
    assert!(body.contains("teardown=\"sudo sh -c $(printf %q \"$VC_TEARDOWN\") sh $VC_TRACEFS\""));

    // the teardown, on fake trees
    let dir = case_dir("vc-teardown");
    let _ = fs::remove_dir_all(&dir);
    let armed = dir.join("armed");
    let ev = armed.join("instances/nn_verifier_check/events/nn_verifier_check/insn_processed");
    fs::create_dir_all(&ev).unwrap();
    fs::write(ev.join("enable"), "1\n").unwrap();
    let ours = "p:nn_verifier_check/insn_processed check_max_stack_depth insn=+8512($arg1):u32\n";
    fs::write(
        armed.join("kprobe_events"),
        format!("p:other/x do_sys_open\n{ours}"),
    )
    .unwrap();
    let empty = dir.join("empty-instance");
    fs::create_dir_all(empty.join("instances/nn_verifier_check")).unwrap();
    fs::write(empty.join("kprobe_events"), "p:other/x do_sys_open\n").unwrap();
    let not_tracefs = dir.join("not-tracefs");
    fs::create_dir_all(not_tracefs.join("instances/nn_verifier_check")).unwrap();
    let script = format!(
        "set -euo pipefail\n{block}\nsh -c \"$VC_TEARDOWN\" sh {} {} {} {}\n",
        armed.display(),
        empty.display(),
        not_tracefs.display(),
        dir.join("missing").display()
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(&script)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", self::text(&out));
    assert!(text_of(&out).is_empty(), "silent: {}", self::text(&out));
    // disabled (a real tracefs would also let the instance go: here its
    // files keep the directory), deleted by appending
    assert_eq!(fs::read_to_string(ev.join("enable")).unwrap(), "0\n");
    assert_eq!(
        fs::read_to_string(armed.join("kprobe_events")).unwrap(),
        format!("p:other/x do_sys_open\n{ours}-:nn_verifier_check/insn_processed\n")
    );
    // an instance with nothing enabled: removed; no event: none deleted
    assert!(!empty.join("instances/nn_verifier_check").exists());
    assert_eq!(
        fs::read_to_string(empty.join("kprobe_events")).unwrap(),
        "p:other/x do_sys_open\n"
    );
    // no kprobe_events: not a tracefs, untouched
    assert!(not_tracefs.join("instances/nn_verifier_check").exists());
}

fn text_of(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

// ── the scripts parse ─────────────────────────────────────────────────────

fn sh_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            sh_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "sh") {
            out.push(p);
        }
    }
}

/// `bash -n` on every lab script and on every `run:` of the workflow (its
/// `${{ … }}` expressions replaced by a word).
#[test]
fn lab_scripts_and_the_workflow_steps_parse() {
    let mut files = Vec::new();
    sh_files(&repo_root().join("deploy/lab"), &mut files);
    files.sort();
    assert!(files.len() >= 10, "{files:?}");
    for f in &files {
        let out = Command::new("bash").arg("-n").arg(f).output().unwrap();
        assert!(out.status.success(), "{}: {}", f.display(), text(&out));
    }
    let dir = case_dir("steps");
    for (i, s) in steps().iter().enumerate() {
        let Some(run) = str_of(s, "run") else {
            continue;
        };
        let mut script = String::new();
        let mut rest = run;
        while let Some(at) = rest.find("${{") {
            script.push_str(&rest[..at]);
            let end = rest[at..].find("}}").expect("closed expression") + at + 2;
            script.push_str("EXPR");
            rest = &rest[end..];
        }
        script.push_str(rest);
        let f = dir.join(format!("step-{i}.sh"));
        fs::write(&f, &script).unwrap();
        let out = Command::new("bash").arg("-n").arg(&f).output().unwrap();
        assert!(out.status.success(), "step {i}: {}\n{script}", text(&out));
    }
}

// ── nn-lab.sh's CI mode ───────────────────────────────────────────────────

fn nn_lab(args: &[&str], env: &[(&str, &str)], name: &str) -> Output {
    let home = case_dir(name);
    let mut cmd = Command::new("bash");
    cmd.arg(repo_root().join(NN_LAB))
        .args(args)
        .env("HOME", &home)
        .env("NN_LAB_DIR", home.join("lab"))
        .env_remove("NN_LAB_DISTRO")
        .env_remove("NN_LAB_ACCEL")
        .env_remove("NN_LAB_LOCKDOWN")
        .env_remove("NN_LAB_CI")
        .stdin(Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

/// CI mode is NN_LAB_CI=1 only (GitHub's own CI=true changes nothing), and
/// it runs a KVM guest or nothing: whpx and tcg are refused before anything
/// runs (exit 2, the configuration error status), as is any other value.
#[test]
fn nn_lab_ci_mode_is_opt_in_and_kvm_only() {
    let ok = nn_lab(&["help"], &[("NN_LAB_CI", "1")], "ci-help");
    assert!(ok.status.success(), "{}", text(&ok));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("NN_LAB_CI=1"));
    for accel in ["whpx", "tcg"] {
        let out = nn_lab(
            &["help"],
            &[("NN_LAB_CI", "1"), ("NN_LAB_ACCEL", accel)],
            &format!("ci-{accel}"),
        );
        assert_eq!(out.status.code(), Some(2), "{accel}: {}", text(&out));
        assert!(
            text(&out).contains("NN_LAB_CI=1 runs the guest under KVM only"),
            "{}",
            text(&out)
        );
    }
    for bad in ["yes", "true", "2"] {
        let out = nn_lab(&["help"], &[("NN_LAB_CI", bad)], "ci-bad");
        assert_eq!(out.status.code(), Some(2), "NN_LAB_CI={bad}");
        assert!(text(&out).contains("unknown NN_LAB_CI"));
    }
    // the lab's whpx stays as it was without NN_LAB_CI, CI=true or not
    let lab = nn_lab(
        &["help"],
        &[("NN_LAB_ACCEL", "whpx"), ("CI", "true")],
        "lab-whpx",
    );
    assert!(lab.status.success(), "{}", text(&lab));
    assert!(!text(&lab).contains("runs the guest under KVM only"));
}

/// The ssh options block, run with or without CI mode, and `ssh -G` over it.
fn ssh_config(ci: Option<&str>, name: &str) -> String {
    let dir = case_dir(name);
    let text = read(NN_LAB);
    let start = text.find("# >>> ssh-options").unwrap();
    let end = text.find("# <<< ssh-options").unwrap();
    let block = &text[start..end];
    fs::write(dir.join("id_ed25519"), "").unwrap();
    let script = format!(
        "set -euo pipefail\nlog() {{ :; }}\ndie() {{ exit 1; }}\n{}LAB_DIR={lab:?}; ROOT_LAB_DIR=$LAB_DIR; KEY=\"$LAB_DIR/id_ed25519\"; GUEST_NAME=ubuntu2404; SSH_PORT=2322\n{block}\nexec ssh -G \"${{SSH_OPTS[@]}}\" nn@127.0.0.1\n",
        ci.map(|c| format!("CI_MODE={c}\n")).unwrap_or_default(),
        lab = dir.display().to_string(),
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(&script)
        .env("CI", "true")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", self::text(&out));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// In CI mode no ssh call can prompt, and one to a guest that stops
/// answering ends after 10 keepalives 30 s apart; host keys are still
/// checked strictly. Without it the lab's options are unchanged.
#[test]
fn nn_lab_ci_mode_never_prompts_and_bounds_a_dead_guest() {
    if !have("ssh") {
        eprintln!("SKIP: no ssh client");
        return;
    }
    let ci = ssh_config(Some("1"), "ssh-ci");
    for want in [
        "batchmode yes",
        "serveraliveinterval 30",
        "serveralivecountmax 10",
        "stricthostkeychecking true",
        "hostkeyalgorithms ssh-ed25519",
    ] {
        assert!(ci.lines().any(|l| l == want), "CI mode: no `{want}`");
    }
    let lab = ssh_config(None, "ssh-lab");
    assert!(
        lab.lines().any(|l| l == "batchmode no"),
        "the lab's ssh is unchanged"
    );
    assert!(lab.lines().any(|l| l == "serveraliveinterval 0"));
    assert!(lab.lines().any(|l| l == "stricthostkeychecking true"));
}

/// In CI mode every cargo build is --locked (external audit SUP-016): the
/// host's eBPF build and every build and test run in the guest, through
/// one variable that is empty in the lab. test-ignored frames its five
/// cargo runs for gate-summary, and a boot that fails shows the guest's
/// console in CI mode.
#[test]
fn nn_lab_ci_mode_builds_locked_and_frames_the_gate() {
    let text = read(NN_LAB);
    assert!(text.contains(
        "LAB_CARGO_LOCKED=\nif [[ $CI_MODE == 1 ]]; then LAB_CARGO_LOCKED=--locked; fi\n"
    ));
    let mut cargo_runs = 0;
    for (n, l) in text.lines().enumerate() {
        let code = l.trim_start();
        if code.starts_with('#') {
            continue;
        }
        for c in ["cargo test --release", "cargo build --release"] {
            if code.contains(c) {
                cargo_runs += 1;
                assert!(
                    code.contains(&format!("{c} $LAB_CARGO_LOCKED")),
                    "{NN_LAB}:{}: `{c}` without $LAB_CARGO_LOCKED",
                    n + 1
                );
            }
        }
    }
    assert!(cargo_runs >= 8, "{cargo_runs}");
    assert!(text.contains(
        "cargo ${LAB_CARGO_LOCKED:+--locked} xtask build-ebpf ${LAB_CARGO_LOCKED:+--locked}"
    ));
    let body = &text[text.find("cmd_test_ignored() {").unwrap()..];
    let body = &body[..body.find("\n}\n").unwrap()];
    for i in 1..=5 {
        assert!(
            body.contains(&format!("lab_ignored_run {i}/5 \"")),
            "run {i}/5"
        );
    }
    assert!(
        !body.contains("    vcargo "),
        "every cargo run of test-ignored is framed"
    );
    let runner = &text[text.find("lab_ignored_run() {").unwrap()..];
    assert!(runner.contains("log \"test-ignored run $1 start: $2\""));
    assert!(runner.contains("log \"test-ignored run $1 end: $2: exit $rc\""));
    let wait = &text[text.find("wait_ssh() {").unwrap()..];
    let wait = &wait[..wait.find("\n}\n").unwrap()];
    // Lab PR 274: the error names the state the guest was last seen in
    // (xtask/tests/lab_host_safety.rs runs it), after the console.
    assert!(wait.contains(
        "lab_serial_tail\n    die \"$(guest_boot_msg \"$boot\" \"${1:-600}\"); see $SERIAL\""
    ));
}

/// The download self-test (deploy/lab/lib/verify-download-test.sh), which
/// covers image-info and fetch-image too: a restored image is checked
/// against the current list in CI mode and replaced when it is another one,
/// never in the lab. Needs GnuPG; skipped without it.
#[test]
fn the_download_self_test_passes() {
    if !(have("gpg") && have("gpgv") && have("gpgconf")) {
        eprintln!("SKIP: no GnuPG on this host");
        return;
    }
    let out = Command::new("bash")
        .arg(repo_root().join("deploy/lab/lib/verify-download-test.sh"))
        .env_remove("CI_MODE")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("== CI glue (image-info, fetch-image)"), "{t}");
    assert!(t.contains(" passed, 0 failed"), "{t}");
}

// ── the expected failures ─────────────────────────────────────────────────

fn expected_rows() -> Vec<Vec<String>> {
    read(EXPECTED)
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect()
}

/// Each expected failure is a recorded follow-up of one guest nn-lab.sh
/// knows, on a test that exists in its suite. The one the gate started with,
/// Debian 13's DNS attribution (nss-resolve), is gone since lab PR 229 fixed
/// it: the list holds no line for it, and the real list run through
/// gate-summary passes a Debian 13 run where that test passes.
#[test]
fn expected_failures_are_recorded_follow_ups() {
    let nn_lab = read(NN_LAB);
    let rows = expected_rows();
    for r in &rows {
        assert_eq!(r.len(), 4, "{EXPECTED}: {r:?}");
        let (distro, suite, test, follow_up) = (&r[0], &r[1], &r[2], &r[3]);
        assert!(
            nn_lab.contains(&format!("\n    {distro})\n")),
            "{EXPECTED}: {distro} is not a guest of nn-lab.sh"
        );
        let file = ["agent/tests", "watchdog/tests"]
            .iter()
            .map(|d| repo_root().join(d).join(format!("{suite}.rs")))
            .find(|p| p.exists())
            .unwrap_or_else(|| panic!("{EXPECTED}: no suite {suite}"));
        let fn_name = test.rsplit("::").next().unwrap();
        assert!(
            fs::read_to_string(&file)
                .unwrap()
                .contains(&format!("fn {fn_name}(")),
            "{EXPECTED}: {suite} has no test {test}"
        );
        assert!(
            follow_up.contains("lab PR") || follow_up.contains("EXTERNAL_AUDIT"),
            "{EXPECTED}: {test}: the follow-up names where it is recorded"
        );
    }
    assert!(
        rows.iter().all(|r| r[2] != DNS_TEST),
        "{EXPECTED}: lab PR 229 fixed the DNS attribution under nss-resolve: {rows:?}"
    );
    let dir = case_dir("real-list");
    let log = dir.join("gate.log");
    fs::write(&log, gate_log(true, "", None)).unwrap();
    let out = Command::new(XTASK)
        .arg("gate-summary")
        .arg("--log")
        .arg(&log)
        .args(["--distro", "debian13", "--kernel", "6.x-test", "--rc", "0"])
        .arg("--expected")
        .arg(repo_root().join(EXPECTED))
        .arg("--json")
        .arg(dir.join("gate-summary.json"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let j: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("gate-summary.json")).unwrap()).unwrap();
    assert_eq!(j["verdict"], "pass");
    assert_eq!(j["expected_failures"].as_array().map(Vec::len), Some(0));
}

// ── gate-summary and gate-report ──────────────────────────────────────────

const DNS_TEST: &str = "net_outbound_connect_records_flow_with_dns_attribution";

/// A libtest run of one suite: (test, passed).
fn suite_log(suite: &str, tests: &[(&str, bool)]) -> String {
    let mut s = format!(
        "     Running tests/{suite}.rs (target/release/deps/{suite}-0123456789abcdef)\n\nrunning {} tests\n",
        tests.len()
    );
    for (t, ok) in tests {
        if *ok {
            s.push_str(&format!("test {t} ... ok\n"));
        } else {
            // a child of the test wrote to the inherited stderr meanwhile
            s.push_str(&format!(
                "test {t} ... 2026-10-21T01:00:00Z  INFO northnarrow_agent: started\nFAILED\n"
            ));
        }
    }
    let failed: Vec<&str> = tests
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(t, _)| *t)
        .collect();
    if !failed.is_empty() {
        s.push_str("\nfailures:\n\n");
        for t in &failed {
            s.push_str(&format!(
                "---- {t} stdout ----\n\nthread '{t}' panicked at agent/tests/{suite}.rs:1:1:\n    an indented line of output\n\n"
            ));
        }
        s.push_str("\nfailures:\n");
        for t in &failed {
            s.push_str(&format!("    {t}\n"));
        }
    }
    s.push_str(&format!(
        "\ntest result: {}. {} passed; {} failed; 0 ignored; 0 measured; 3 filtered out; finished in 1.00s\n\n",
        if failed.is_empty() { "ok" } else { "FAILED" },
        tests.len() - failed.len(),
        failed.len()
    ));
    if !failed.is_empty() {
        s.push_str(&format!(
            "error: test failed, to rerun pass `-p northnarrow-agent --test {suite}`\n\nCaused by:\n  process didn't exit successfully: `target/release/deps/{suite}-0123456789abcdef --ignored` (exit status: 101)\n"
        ));
    }
    s
}

fn run_frame(n: usize, body: &str, exit: Option<i32>) -> String {
    let mut s = format!("nn-lab: test-ignored run {n}/5 start: run {n}\n{body}");
    if let Some(e) = exit {
        s.push_str(&format!(
            "nn-lab: test-ignored run {n}/5 end: run {n}: exit {e}\n"
        ));
    }
    s
}

/// A whole test-ignored log: five runs, run 3 holding `net` (the DNS test
/// passing or not) and `extra`.
fn gate_log(dns_ok: bool, extra: &str, run3_exit: Option<i32>) -> String {
    let mut s =
        String::from("nn-lab: NN_LAB_IGNORED_SKIP: skipping the tests matching: soak::long\n");
    s.push_str(&run_frame(
        1,
        &suite_log("fixture_selftest", &[("iptables::iptables_guard_a", true)]),
        Some(0),
    ));
    s.push_str(&run_frame(
        2,
        &suite_log(
            "privileged_map_pin",
            &[(
                "protected_pids_kernel_id_is_stable_across_agent_restart",
                true,
            )],
        ),
        Some(0),
    ));
    let run3 = format!(
        "{}{}{extra}",
        suite_log(
            "net_privileged_e2e",
            &[(DNS_TEST, dns_ok), ("net_udp_flow_recorded", true)]
        ),
        suite_log("canary_privileged_e2e", &[("canary_trips", true)]),
    );
    let exit3 = run3_exit.or(Some(if dns_ok { 0 } else { 101 }));
    s.push_str(&run_frame(3, &run3, exit3));
    s.push_str(&run_frame(
        4,
        &suite_log("privileged_e2e", &[("watchdog_respawns", true)]),
        Some(0),
    ));
    s.push_str(&run_frame(
        5,
        &suite_log("fim_privileged_e2e", &[("fim_detects", true)]),
        Some(0),
    ));
    s
}

struct Gate {
    status: Option<i32>,
    out: String,
    json: serde_json::Value,
    markdown: String,
}

fn gate_summary(name: &str, log: Option<&str>, distro: &str, extra: &[&str]) -> Gate {
    let dir = case_dir(name);
    let log_path = dir.join("gate.log");
    if let Some(l) = log {
        fs::write(&log_path, l).unwrap();
    }
    let json = dir.join("gate-summary.json");
    let md = dir.join("gate-summary.md");
    let out = Command::new(XTASK)
        .arg("gate-summary")
        .arg("--log")
        .arg(&log_path)
        .args([
            "--distro",
            distro,
            "--kernel",
            "6.x-test",
            "--commit",
            "0123456789abcdef0123456789abcdef01234567",
        ])
        .arg("--expected")
        .arg(expected_fixture(&dir))
        .arg("--json")
        .arg(&json)
        .arg("--markdown")
        .arg(&md)
        .args(extra)
        .output()
        .unwrap();
    let j =
        fs::read_to_string(&json).unwrap_or_else(|_| panic!("no summary written: {}", text(&out)));
    Gate {
        status: out.status.code(),
        out: text(&out),
        json: serde_json::from_str(&j).unwrap(),
        markdown: fs::read_to_string(&md).unwrap_or_default(),
    }
}

/// An expected-failures list in `deploy/lab/expected-failures.tsv`'s
/// format holding the one line the gate started with (Debian 13's DNS
/// attribution under nss-resolve), for the gate-summary and gate-report
/// tests: they check the mechanism, whatever the real list holds today
/// (lab PR 229 closed that follow-up and removed its line).
fn expected_fixture(dir: &Path) -> PathBuf {
    let path = dir.join("expected-failures.tsv");
    let header: String = read(EXPECTED)
        .lines()
        .take_while(|l| l.starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(
        &path,
        format!(
            "{header}debian13\tnet_privileged_e2e\t{DNS_TEST}\tDNS attribution on hosts that \
             resolve through systemd-resolved (nss-resolve; a fixture of the line lab PR 164 \
             recorded)\n"
        ),
    )
    .unwrap();
    path
}

fn reasons(g: &Gate) -> String {
    g.json["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Debian 13's DNS attribution fails as the follow-up says: the run passes,
/// and the summary shows it — counted in `failed`, listed with its outcome
/// and follow-up, apart from the passes. The same log on another guest
/// fails: an expected failure belongs to its distro only.
#[test]
fn gate_summary_shows_an_expected_failure_and_only_on_its_guest() {
    let log = gate_log(false, "", None);
    let g = gate_summary(
        "xfail-d13",
        Some(&log),
        "debian13",
        &["--rc", "1", "--step", "up=success"],
    );
    assert_eq!(g.status, Some(0), "{}", g.out);
    assert_eq!(g.json["verdict"], "pass");
    let t = &g.json["totals"];
    assert_eq!(
        (
            t["suites"].as_u64(),
            t["passed"].as_u64(),
            t["failed"].as_u64()
        ),
        (Some(6), Some(6), Some(1))
    );
    assert_eq!(t["expected_failures"].as_u64(), Some(1));
    assert_eq!(g.json["expected_failures"][0]["test"], DNS_TEST);
    assert_eq!(
        g.json["expected_failures"][0]["outcome"],
        "failed as expected"
    );
    assert!(
        g.json["expected_failures"][0]["follow_up"]
            .as_str()
            .unwrap()
            .contains("nss")
            || g.json["expected_failures"][0]["follow_up"]
                .as_str()
                .unwrap()
                .contains("systemd-resolved")
    );
    assert_eq!(g.json["failed_tests"][0]["expected"], true);
    assert_eq!(g.json["kernel"], "6.x-test");
    assert_eq!(g.json["runs"].as_array().unwrap().len(), 5);
    assert!(
        g.markdown
            .contains("| debian13 | 6.x-test | 6 | 6 | 1 | 1 | 0 | ✅ pass (1 expected failure) |"),
        "{}",
        g.markdown
    );
    assert!(g.markdown.contains(&format!(
        "`net_privileged_e2e` › `{DNS_TEST}`: **failed as expected**"
    )));
    assert!(
        g.markdown
            .contains("skipping the tests matching: soak::long"),
        "the note is kept"
    );

    let g = gate_summary("xfail-u2404", Some(&log), "ubuntu2404", &["--rc", "1"]);
    assert_eq!(g.status, Some(1), "{}", g.out);
    assert_eq!(g.json["verdict"], "fail");
    assert!(
        reasons(&g).contains(&format!("failed: `net_privileged_e2e` › `{DNS_TEST}`")),
        "{}",
        reasons(&g)
    );
    assert_eq!(g.json["expected_failures"].as_array().unwrap().len(), 0);
}

/// The list cannot go stale: an expected failure that passes, or that does
/// not run, fails the run and says what to do.
#[test]
fn gate_summary_fails_a_stale_expected_failure() {
    let g = gate_summary(
        "xpass",
        Some(&gate_log(true, "", None)),
        "debian13",
        &["--rc", "0"],
    );
    assert_eq!(g.status, Some(1), "{}", g.out);
    assert_eq!(g.json["expected_failures"][0]["outcome"], "passed");
    assert!(
        reasons(&g).contains("remove its line from deploy/lab/expected-failures.tsv"),
        "{}",
        reasons(&g)
    );

    let renamed = gate_log(true, "", None).replace(DNS_TEST, "net_dns_attribution_renamed");
    let g = gate_summary("xrenamed", Some(&renamed), "debian13", &["--rc", "0"]);
    assert_eq!(g.status, Some(1));
    assert_eq!(g.json["expected_failures"][0]["outcome"], "did not run");

    let ignored = gate_log(true, "", None).replace(
        &format!("test {DNS_TEST} ... ok"),
        &format!("test {DNS_TEST} ... ignored"),
    );
    let g = gate_summary("xignored", Some(&ignored), "debian13", &["--rc", "0"]);
    assert_eq!(g.status, Some(1));
    assert_eq!(g.json["expected_failures"][0]["outcome"], "did not run");
}

/// What a count of `test result:` lines cannot see: a test binary that died
/// without its summary (killed, a timeout, the guest gone), a cargo run that
/// failed without a failing test (a build error), a run that never ended,
/// a run that never started — each fails the gate, expected failure or not.
#[test]
fn gate_summary_fails_what_no_summary_line_shows() {
    let crashed = "error: test failed, to rerun pass `-p northnarrow-agent --test response_privileged_e2e`\n\nCaused by:\n  process didn't exit successfully: `x` (signal: 9, SIGKILL: kill)\n";
    let g = gate_summary(
        "crash",
        Some(&gate_log(false, crashed, None)),
        "debian13",
        &["--rc", "1"],
    );
    assert_eq!(g.status, Some(1), "{}", g.out);
    assert!(
        reasons(&g).contains("1 test binary failed without a libtest summary"),
        "{}",
        reasons(&g)
    );

    let build = "error[E0425]: cannot find value `x` in this scope\nerror: could not compile `northnarrow-agent` (lib) due to 1 previous error\n";
    let log = gate_log(true, "", None).replace(
        "nn-lab: test-ignored run 4/5 start: run 4\n",
        &format!("nn-lab: test-ignored run 4/5 start: run 4\n{build}nn-lab: test-ignored run 4/5 end: run 4: exit 101\nnn-lab: test-ignored run 4/5 start: run 4b\n"),
    );
    let g = gate_summary("build-error", Some(&log), "ubuntu2404", &["--rc", "1"]);
    assert_eq!(g.status, Some(1));
    let r = reasons(&g);
    assert!(r.contains("the build failed"), "{r}");
    assert!(
        r.contains("cargo run 4/5 (run 4) exited 101 without a failed test summary"),
        "{r}"
    );

    let cut = gate_log(true, "", None);
    let cut = &cut[..cut.find("nn-lab: test-ignored run 4/5 start").unwrap()];
    let cut = cut.replace("nn-lab: test-ignored run 3/5 end: run 3: exit 0\n", "");
    let g = gate_summary("cut", Some(&cut), "ubuntu2404", &[]);
    assert_eq!(g.status, Some(1));
    let r = reasons(&g);
    assert!(r.contains("cargo run 3/5 (run 3) did not finish"), "{r}");
    assert!(
        r.contains("3 of test-ignored's 5 cargo runs started"),
        "{r}"
    );

    let died = format!(
        "{}nn-lab: ERROR: guest is not running\n",
        gate_log(true, "", None)
    );
    let g = gate_summary("lab-error", Some(&died), "ubuntu2404", &["--rc", "1"]);
    assert_eq!(g.status, Some(1));
    assert!(reasons(&g).contains("nn-lab.sh: guest is not running"));
}

/// A job that stopped before the gate (the boot, the build) still writes a
/// summary: which step failed, and that no suite ran.
#[test]
fn gate_summary_reports_a_gate_that_did_not_run() {
    let g = gate_summary(
        "no-log",
        None,
        "debian12",
        &[
            "--step",
            "kvm=success",
            "--step",
            "up=failure",
            "--step",
            "test-ignored=skipped",
        ],
    );
    assert_eq!(g.status, Some(1));
    let r = reasons(&g);
    assert!(r.contains("step `up`: failure"), "{r}");
    assert!(r.contains("step `test-ignored`: skipped"), "{r}");
    assert!(r.contains("no gate log"), "{r}");
    assert!(
        g.markdown.contains("up ❌") && g.markdown.contains("kvm ✅"),
        "{}",
        g.markdown
    );
    assert!(g.markdown.contains("— FAIL"));

    let g = gate_summary(
        "all-green",
        Some(&gate_log(true, "", None)),
        "ubuntu2204",
        &["--rc", "0", "--step", "up=success"],
    );
    assert_eq!(g.status, Some(0), "{}", g.out);
    assert_eq!(g.json["totals"]["failed"].as_u64(), Some(0));
}

/// The maintainer's report: one row per guest in the lab's order, the
/// expected failures and every failure's reason, from the artefacts as
/// `gh run download` lays them out.
#[test]
fn gate_report_tabulates_the_artefacts_of_a_run() {
    let d13 = gate_summary(
        "report-d13",
        Some(&gate_log(false, "", None)),
        "debian13",
        &["--rc", "1", "--run-url", "https://example.invalid/runs/1"],
    );
    let u22 = gate_summary(
        "report-u22",
        Some(&gate_log(true, "", None)),
        "ubuntu2204",
        &["--rc", "0"],
    );
    assert_eq!((d13.status, u22.status), (Some(0), Some(0)));
    let dl = case_dir("report");
    for (name, src) in [
        ("lab-gate-debian13", "report-d13"),
        ("lab-gate-ubuntu2204", "report-u22"),
    ] {
        fs::create_dir_all(dl.join(name)).unwrap();
        fs::copy(
            case_dir_path(src).join("gate-summary.json"),
            dl.join(name).join("gate-summary.json"),
        )
        .unwrap();
    }
    let out = Command::new(XTASK)
        .arg("gate-report")
        .arg(&dl)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let md = String::from_utf8_lossy(&out.stdout);
    let u = md.find("| ubuntu2204 |").expect(&md);
    let d = md.find("| debian13 |").expect(&md);
    assert!(u < d, "the lab's order:\n{md}");
    assert!(md.contains("`0123456789ab`"), "{md}");
    assert!(md.contains("https://example.invalid/runs/1"));
    assert!(
        md.contains(&format!(
            "debian13: `net_privileged_e2e` › `{DNS_TEST}`: **failed as expected**"
        )),
        "{md}"
    );
    assert!(md.contains("Every guest passed."));
    let none = Command::new(XTASK)
        .arg("gate-report")
        .arg(case_dir("report-empty"))
        .output()
        .unwrap();
    assert!(
        !none.status.success(),
        "a directory without summaries is an error"
    );
}

fn case_dir_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("lab-ci")
        .join(name)
}

// ── lot 1.10: the CI eBPF object in the lab, the guest's builds, its disk ──

/// The text between `# >>> {name}` and `# <<< {name}` in nn-lab.sh.
fn nn_lab_block(name: &str) -> String {
    let text = read(NN_LAB);
    let start = text
        .find(&format!("# >>> {name}"))
        .unwrap_or_else(|| panic!("{NN_LAB}: no `# >>> {name}` block"));
    let end = text[start..]
        .find(&format!("# <<< {name}"))
        .map(|i| start + i)
        .unwrap_or_else(|| panic!("{NN_LAB}: `{name}` block not closed"));
    text[start..end].to_string()
}

/// A shell function of nn-lab.sh, from `name() {` to its closing `}`.
fn nn_lab_fn(name: &str) -> String {
    let text = read(NN_LAB);
    let start = text
        .find(&format!("\n{name}() {{"))
        .unwrap_or_else(|| panic!("{NN_LAB}: no function {name}"))
        + 1;
    let end = text[start..].find("\n}\n").unwrap() + start + 3;
    text[start..end].to_string()
}

/// An `ebpf-object` artefact as `gh run download <run> -n ebpf-object`
/// writes it: the object, its build stamp (v2: magic, source hash, the
/// object's sha256) and its sha256 line. Returns the object's sha256.
fn fake_ebpf_artifact(
    dir: &Path,
    object: &[u8],
    sha_file: Option<&str>,
    stamp_obj: Option<&str>,
) -> String {
    fs::create_dir_all(dir).unwrap();
    let sha = ebpf_guard::sha256_hex(object);
    fs::write(dir.join("northnarrow-agent-ebpf"), object).unwrap();
    fs::write(
        dir.join("northnarrow-agent-ebpf.buildhash"),
        format!(
            "{}\n{}\n{}\n",
            ebpf_guard::STAMP_VERSION,
            "0".repeat(64),
            stamp_obj.unwrap_or(&sha)
        ),
    )
    .unwrap();
    if let Some(line) = sha_file {
        fs::write(
            dir.join("northnarrow-agent-ebpf.sha256"),
            format!("{line}  northnarrow-agent-ebpf\n"),
        )
        .unwrap();
    }
    sha
}

/// One refused artefact: what it is, the environment, what the refusal says.
type ArtifactCase = (&'static str, Vec<(&'static str, String)>, String);

/// Lot 1.10 (P2-1 of the review of #618): `sync` takes the eBPF object a CI
/// run built (`NN_LAB_EBPF_ARTIFACT`, the directory `gh run download <run>
/// -n ebpf-object` wrote) only with the sha256 the run printed
/// (`NN_LAB_EBPF_SHA256`), and refuses it — exit 1, before the guest is
/// even looked at — when that sha256 is missing or malformed, when the
/// object's is another, when the artefact's own `.sha256` or its build
/// stamp names another object; a sha256 without an artefact is refused too
/// (the host build is never checked against one). A good artefact passes
/// the check and only then meets the guest (none here: "not running").
#[test]
fn nn_lab_sync_takes_a_ci_ebpf_object_only_with_its_run_s_sha256() {
    let base = case_dir("ebpf-artifact");
    let good = base.join("good");
    let object = b"\x7fELF the object CI tested";
    let sha = ebpf_guard::sha256_hex(object);
    fake_ebpf_artifact(&good, object, Some(&sha), None);
    let other = ebpf_guard::sha256_hex(b"another object");
    let tampered = base.join("tampered");
    fake_ebpf_artifact(
        &tampered,
        b"\x7fELF the object, one byte changed",
        Some(&sha),
        Some(&sha),
    );
    let own_sha = base.join("own-sha");
    let t = fake_ebpf_artifact(
        &own_sha,
        b"\x7fELF swapped with its own sha256",
        Some(&sha),
        None,
    );
    let stamp = base.join("stamp");
    let s = fake_ebpf_artifact(
        &stamp,
        b"\x7fELF a stamp of another object",
        None,
        Some(&other),
    );
    let empty = base.join("empty");
    fs::create_dir_all(&empty).unwrap();
    let cases: Vec<ArtifactCase> = vec![
        (
            "no sha256",
            vec![("NN_LAB_EBPF_ARTIFACT", good.display().to_string())],
            "NN_LAB_EBPF_ARTIFACT needs NN_LAB_EBPF_SHA256".to_string(),
        ),
        (
            "not a sha256",
            vec![
                ("NN_LAB_EBPF_ARTIFACT", good.display().to_string()),
                ("NN_LAB_EBPF_SHA256", sha.to_uppercase()),
            ],
            "is not a sha256".to_string(),
        ),
        (
            "another object",
            vec![
                ("NN_LAB_EBPF_ARTIFACT", good.display().to_string()),
                ("NN_LAB_EBPF_SHA256", other.clone()),
            ],
            format!("has sha256 {sha}, not {other}; nothing synced"),
        ),
        (
            "an object changed after the run",
            vec![
                ("NN_LAB_EBPF_ARTIFACT", tampered.display().to_string()),
                ("NN_LAB_EBPF_SHA256", sha.clone()),
            ],
            "eBPF artefact refused: ".to_string(),
        ),
        (
            "an object swapped, the given sha256 its own",
            vec![
                ("NN_LAB_EBPF_ARTIFACT", own_sha.display().to_string()),
                ("NN_LAB_EBPF_SHA256", t.clone()),
            ],
            format!("its .sha256 names {sha}, not {t}"),
        ),
        (
            "a stamp of another object",
            vec![
                ("NN_LAB_EBPF_ARTIFACT", stamp.display().to_string()),
                ("NN_LAB_EBPF_SHA256", s.clone()),
            ],
            format!("its build stamp names object {other}, not {s}"),
        ),
        (
            "no object",
            vec![
                ("NN_LAB_EBPF_ARTIFACT", empty.display().to_string()),
                ("NN_LAB_EBPF_SHA256", sha.clone()),
            ],
            "no northnarrow-agent-ebpf and its .buildhash".to_string(),
        ),
        (
            "a sha256 for the host build",
            vec![("NN_LAB_EBPF_SHA256", sha.clone())],
            "NN_LAB_EBPF_SHA256 without NN_LAB_EBPF_ARTIFACT".to_string(),
        ),
    ];
    for (what, env, want) in &cases {
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let out = nn_lab(&["sync"], &env, "ebpf-artifact-run");
        assert_eq!(out.status.code(), Some(1), "{what}: {}", text(&out));
        assert!(
            text(&out).contains(want.as_str()),
            "{what}: no `{want}` in {}",
            text(&out)
        );
        assert!(
            !text(&out).contains("guest is not running"),
            "{what}: refused before the guest is looked at: {}",
            text(&out)
        );
    }
    let out = nn_lab(
        &["sync"],
        &[
            ("NN_LAB_EBPF_ARTIFACT", good.display().to_string().as_str()),
            ("NN_LAB_EBPF_SHA256", sha.as_str()),
        ],
        "ebpf-artifact-run",
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("guest is not running") && !text(&out).contains("refused"),
        "a good artefact passes the check: {}",
        text(&out)
    );
}

/// Lot 1.10: `verifier-check synced` loads the object the last `sync` sent
/// and checks that it is the one: against NN_LAB_EBPF_SHA256 (the CI
/// run's) or, without it, the sha256 that sync recorded. The guest's copy
/// is checked before any agent is stopped or anything loaded, and the
/// report's own `object: …, sha256 …` line after the run; either one
/// another object fails the check (exit 1). With nothing to compare
/// against, `synced` is refused.
#[test]
fn verifier_check_synced_fails_on_an_object_that_is_not_the_one_synced() {
    let f = nn_lab_fn("cmd_verifier_check");
    let art = nn_lab_block("ebpf-artifact");
    let teardown = nn_lab_block("verifier-check-teardown");
    let good = "a".repeat(64);
    let bad = "b".repeat(64);
    let run = |name: &str,
               guest: &str,
               report: &str,
               env_sha: Option<&str>,
               recorded: Option<&str>| {
        let dir = case_dir(&format!("vc-synced-{name}"));
        let calls = dir.join("calls");
        if let Some(r) = recorded {
            fs::write(dir.join("synced-ebpf"), format!("{r} artifact /x\n")).unwrap();
        }
        let script = format!(
            "set -euo pipefail\nlog() {{ printf 'nn-lab: %s\\n' \"$*\" >&2; }}\ndie() {{ log \"ERROR: $*\"; exit 1; }}\n\
             LAB_DIR={dir:?}; DISTRO=alma9; REPO=/nonexistent\n{art}\n{teardown}\n\
             vm_running() {{ return 0; }}\nlab_purge_pins() {{ echo purge >> {calls:?}; }}\n\
             vssh() {{ echo \"vssh: $*\" >> {calls:?}; case \"$*\" in\n\
               *--verifier-check*) printf 'object: x, sha256 %s, 10 bytes, 3 programs\\n' {report};;\n\
               sha256sum*) printf '%s  x\\n' {guest};;\n\
               *is-active*) return 1;;\n\
             esac; }}\n{f}\ncmd_verifier_check synced\n",
            dir = dir.display().to_string(),
            calls = calls.display().to_string(),
        );
        let mut cmd = Command::new("bash");
        cmd.arg("-c").arg(&script).stdin(Stdio::null());
        cmd.env_remove("NN_LAB_EBPF_SHA256");
        if let Some(s) = env_sha {
            cmd.env("NN_LAB_EBPF_SHA256", s);
        }
        let out = cmd.output().unwrap();
        let calls = fs::read_to_string(&calls).unwrap_or_default();
        (out, calls)
    };
    // the CI run's sha256, or the one sync recorded: the same object passes
    for (env, rec) in [(Some(good.as_str()), None), (None, Some(good.as_str()))] {
        let (out, calls) = run("same", &good, &good, env, rec);
        assert!(out.status.success(), "{}", text(&out));
        assert!(calls.contains("--verifier-check"), "{calls}");
        assert!(text(&out).contains("as expected"), "{}", text(&out));
    }
    // the guest's copy another object: refused before anything is loaded
    let (out, calls) = run("guest", &bad, &bad, Some(&good), None);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains(&format!("the guest's object has sha256 {bad}, not {good}")));
    assert!(
        !calls.contains("--verifier-check"),
        "nothing loaded: {calls}"
    );
    // the report names another object: the run fails
    let (out, calls) = run("report", &good, &bad, None, Some(&good));
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(calls.contains("--verifier-check"));
    assert!(text(&out).contains(&format!("the report names object sha256 {bad}, not {good}")));
    // nothing to compare against
    let (out, calls) = run("none", &good, &good, None, None);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("no sha256 to check the guest's object against"));
    assert!(!calls.contains("--verifier-check"));
}

/// Lot 1.10 (26/11): every cargo run in the guest gets one release LTO and
/// a bounded number of jobs. The test builds (`cargo test --release`) used
/// Cargo.toml's fat LTO while `build` used thin: two release trees on the
/// guest's disk, and fat-LTO links of several test binaries at once on
/// 8 GiB, which left the 24.04 guest's ssh unanswered. The knobs are set in
/// vcargo only; every `cargo build` / `cargo test` of nn-lab.sh runs
/// through it (directly or by lab_ignored_run); thin and half the vCPUs
/// in the lab, all of them in CI mode; a bad value is a usage error. The
/// lab user's cargo and rustup homes are named too, as `$HOME` expands in
/// the guest before sudo: the RHEL family's sudo sets HOME=/root, and root's
/// `cargo test` on the AlmaLinux guest installed a second toolchain and
/// rebuilt the workspace beside `build`'s.
#[test]
fn every_cargo_run_in_the_guest_gets_one_lto_and_bounded_jobs() {
    let block = nn_lab_block("guest-cargo");
    let env_of = |ci: &str, cpus: &str, extra: &[(&str, &str)]| {
        // the stub takes the command apart as the guest's shell would: `bash -c <inner>`
        let script = format!(
            "set -euo pipefail\nCI_MODE={ci}; CPUS={cpus}\n{block}\n\
             vssh() {{ eval \"set -- $*\"; printf '%s\\n' \"$3\"; }}\nvcargo 'cargo build --release'\n"
        );
        let mut cmd = Command::new("bash");
        cmd.arg("-c").arg(&script).stdin(Stdio::null());
        for v in ["NN_LAB_LTO", "NN_LAB_JOBS"] {
            cmd.env_remove(v);
        }
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    };
    for (ci, cpus, extra, want) in [
        (
            "0",
            "4",
            vec![],
            "CARGO_PROFILE_RELEASE_LTO=thin CARGO_BUILD_JOBS=2",
        ),
        (
            "0",
            "1",
            vec![],
            "CARGO_PROFILE_RELEASE_LTO=thin CARGO_BUILD_JOBS=1",
        ),
        (
            "1",
            "4",
            vec![],
            "CARGO_PROFILE_RELEASE_LTO=thin CARGO_BUILD_JOBS=4",
        ),
        (
            "0",
            "4",
            vec![("NN_LAB_LTO", "fat"), ("NN_LAB_JOBS", "3")],
            "CARGO_PROFILE_RELEASE_LTO=fat CARGO_BUILD_JOBS=3",
        ),
    ] {
        let out = env_of(ci, cpus, &extra);
        assert!(out.status.success(), "{}", text(&out));
        let cmd = text_of(&out);
        assert!(
            cmd.contains(&format!(
                "; export {want} CARGO_HOME=$HOME/.cargo RUSTUP_HOME=$HOME/.rustup; "
            )),
            "CI_MODE={ci} CPUS={cpus} {extra:?}: {cmd}"
        );
        let env_at = cmd.find("CARGO_PROFILE_RELEASE_LTO").unwrap();
        let cd_at = cmd
            .find("cd ~/northnarrow && cargo build --release")
            .expect(&cmd);
        assert!(env_at < cd_at, "set before the command: {cmd}");
    }
    for (k, v) in [
        ("NN_LAB_LTO", "yes"),
        ("NN_LAB_JOBS", "0"),
        ("NN_LAB_JOBS", "many"),
    ] {
        let out = env_of("0", "4", &[(k, v)]);
        assert_eq!(out.status.code(), Some(2), "{k}={v}: {}", text(&out));
    }
    // one place: the knobs are vcargo's, and every guest cargo build or test goes through it
    let text = read(NN_LAB);
    let (start, end) = (
        text.find("# >>> guest-cargo").unwrap(),
        text.find("# <<< guest-cargo").unwrap(),
    );
    for (n, l) in text.lines().enumerate() {
        let at = text.lines().take(n).map(|l| l.len() + 1).sum::<usize>();
        let code = l.trim_start();
        if code.starts_with('#') || (start..end).contains(&at) {
            continue;
        }
        for knob in ["CARGO_PROFILE_RELEASE_LTO", "CARGO_BUILD_JOBS"] {
            assert!(
                !code.contains(knob),
                "{NN_LAB}:{}: {knob} outside vcargo",
                n + 1
            );
        }
        if code.contains("cargo build") || code.contains("cargo test") {
            assert!(
                code.starts_with("vcargo \"") || code.starts_with("lab_ignored_run "),
                "{NN_LAB}:{}: a guest cargo run outside vcargo: {code}",
                n + 1
            );
        }
    }
    let runner = nn_lab_fn("lab_ignored_run");
    assert!(runner.contains("vcargo \"$3\""), "{runner}");
    // the guest's own memory: under 5.5 GiB one job (two rustc at 4 GiB were
    // OOM-killed); NN_LAB_JOBS and CI mode keep theirs
    let home = case_dir("guest-cargo-memory");
    fs::create_dir_all(home.join("northnarrow")).unwrap();
    let meminfo = home.join("meminfo").display().to_string();
    for (kb, ci, jobs, want) in [
        ("4026532", "0", None, "1"),
        ("6091264", "0", None, "2"),
        ("4026532", "0", Some("3"), "3"),
        ("4026532", "1", None, "4"),
    ] {
        fs::write(&meminfo, format!("MemTotal:       {kb} kB\n")).unwrap();
        let script = format!(
            "set -euo pipefail\nCI_MODE={ci}; CPUS=4\n{block}\n\
             vssh() {{ eval \"set -- $*\"; bash -c \"${{3//\\/proc\\/meminfo/{meminfo}}}\"; }}\n\
             vcargo 'echo jobs=$CARGO_BUILD_JOBS'\n"
        );
        let mut cmd = Command::new("bash");
        cmd.arg("-c")
            .arg(&script)
            .env("HOME", &home)
            .stdin(Stdio::null());
        cmd.env_remove("NN_LAB_LTO").env_remove("NN_LAB_JOBS");
        if let Some(j) = jobs {
            cmd.env("NN_LAB_JOBS", j);
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            text_of(&out),
            format!("jobs={want}"),
            "MemTotal {kb} kB, CI_MODE={ci}, NN_LAB_JOBS={jobs:?}"
        );
    }
}

/// Lot 1.10 (26/11, the 24.04 guest down to 2.9 GB free): `build` first
/// makes room on the guest's disk. At NN_LAB_MIN_FREE_GB or more nothing is
/// removed; below, what no lab command reuses goes first, then the release
/// tree (with sudo: the privileged runs leave root's files there), and a
/// guest still below is refused with the grow-disk hint.
#[test]
fn the_guest_disk_gets_room_before_a_build_or_the_build_is_refused() {
    let block = nn_lab_block("guest-disk");
    let build = nn_lab_fn("cmd_build");
    assert!(
        build.find("\n    guest_disk_room\n").unwrap() < build.find("\n    vcargo \"").unwrap(),
        "the room is made before the build: {build}"
    );
    let run = |name: &str, frees: &[u32]| {
        let dir = case_dir(&format!("guest-disk-{name}"));
        let calls = dir.join("calls");
        let left = dir.join("frees");
        fs::write(
            &left,
            frees.iter().map(|f| format!("{f}\n")).collect::<String>(),
        )
        .unwrap();
        let script = format!(
            "set -euo pipefail\nlog() {{ printf 'nn-lab: %s\\n' \"$*\" >&2; }}\ndie() {{ log \"ERROR: $*\"; exit 1; }}\n\
             {block}\n\
             vssh() {{ case \"$*\" in\n\
               *df\\ -P*) head -1 {left:?}; sed -i 1d {left:?};;\n\
               *) echo \"vssh: $*\" >> {calls:?}; cat >/dev/null;;\n\
             esac; }}\nvcargo() {{ echo \"vcargo: $*\" >> {calls:?}; }}\nguest_disk_room\n",
            left = left.display().to_string(),
            calls = calls.display().to_string(),
        );
        let out = Command::new("bash")
            .arg("-c")
            .arg(&script)
            .env_remove("NN_LAB_MIN_FREE_GB")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (out, fs::read_to_string(&calls).unwrap_or_default())
    };
    let (out, calls) = run("enough", &[20]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(calls.is_empty(), "nothing removed: {calls}");
    let (out, calls) = run("first-pass", &[3, 9]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        calls.contains("vssh: bash -s") && !calls.contains("rm -rf ~/northnarrow/target"),
        "{calls}"
    );
    let (out, calls) = run("release-tree", &[3, 5, 12]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        calls.contains("vssh: sudo rm -rf ~/northnarrow/target"),
        "{calls}"
    );
    assert!(
        !calls.contains("cargo clean"),
        "cargo clean cannot remove root's files: {calls}"
    );
    let (out, _) = run("full", &[3, 4, 5]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("nn-lab.sh grow-disk +10G"),
        "{}",
        text(&out)
    );
    // the first pass keeps the release tree and the tests' tmp dir, with sudo
    assert!(block.contains("release | tmp) ;; *) sudo rm -rf \"$d\""));
}

/// A guest build that fails — cargo's error, a build killed (the OOM
/// killer's SIGKILL), a binary missing — fails `install` before install.sh,
/// even with the last build's binaries still in the tree (they once went in
/// under rc 0); and binaries installed that are not the build's (sha256)
/// fail it before the units start. The guest is a directory: cmd_build's
/// own command runs there, with a fake cargo.
#[test]
fn a_failed_lab_build_installs_nothing_and_the_install_is_the_build_s() {
    use std::os::unix::fs::PermissionsExt;
    let funcs = ["cmd_build", "lab_bin_sums", "cmd_install"]
        .map(nn_lab_fn)
        .join("\n");
    let bins = "northnarrow-agent northnarrow-watchdog nn-admin northnarrow-scan";
    let run = |name: &str, build: &str, swap: bool| {
        let dir = case_dir(&format!("build-integrity-{name}"));
        let (home, bin) = (dir.join("home"), dir.join("usr-local-bin"));
        let rel = home.join("northnarrow/target/release");
        fs::create_dir_all(&rel).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(home.join("bin")).unwrap();
        for b in bins.split(' ') {
            fs::write(rel.join(b), format!("the last build's {b}\n")).unwrap();
        }
        let cargo = home.join("bin/cargo");
        fs::write(
            &cargo,
            format!(
                "#!/bin/sh\ncase $FAKE_BUILD in\n\
                 fail) echo 'error: could not compile `nn-linux` (lib)'; exit 101 ;;\n\
                 killed) kill -9 $$ ;;\nesac\n\
                 for b in {bins}; do echo \"this build's $b\" > target/release/$b; done\n\
                 if [ \"$FAKE_BUILD\" = no-scan ]; then rm target/release/northnarrow-scan; fi\n\
                 echo '    Finished `release` profile [optimized] target(s)'\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
        let (home, bin, rel, calls) = (
            home.display().to_string(),
            bin.display().to_string(),
            rel.display().to_string(),
            dir.join("calls").display().to_string(),
        );
        let swap = if swap {
            format!("echo another > {bin}/northnarrow-agent")
        } else {
            ":".to_string()
        };
        let script = format!(
            "set -euo pipefail\nlog() {{ printf 'nn-lab: %s\\n' \"$*\" >&2; }}\ndie() {{ log \"ERROR: $*\"; exit 1; }}\n\
             LAB_CARGO_LOCKED=; LAB_AGENT_FEATURES=test-privileged\n{funcs}\n\
             vm_running() {{ return 0; }}\nguest_disk_room() {{ :; }}\nlab_purge_pins() {{ :; }}\nguest_provision_nftables() {{ :; }}\n\
             lab_start_units() {{ echo start >> {calls}; }}\n\
             vssh() {{ (cd {home} && bash -c \"${{1//\\/usr\\/local\\/bin/{bin}}}\"); }}\n\
             vcargo() {{ case \"$*\" in\n\
               *install.sh*) echo install >> {calls}; cp {rel}/* {bin}/; {swap};;\n\
               *) (cd {home}/northnarrow && PATH={home}/bin:$PATH bash -c \"$*\");;\n\
             esac; }}\ncmd_install\n"
        );
        let out = Command::new("bash")
            .arg("-c")
            .arg(&script)
            .env("FAKE_BUILD", build)
            .env_remove("NN_LAB_PROFILE")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let installed = fs::read_dir(&bin).unwrap().count();
        (
            out,
            fs::read_to_string(&calls).unwrap_or_default(),
            installed,
        )
    };
    for (build, says) in [
        ("fail", "ERROR: the guest's build failed"),
        ("killed", "ERROR: the guest's build failed"),
        (
            "no-scan",
            "ERROR: the build did not leave the four binaries",
        ),
    ] {
        let (out, calls, installed) = run(build, build, false);
        assert_eq!(out.status.code(), Some(1), "{build}: {}", text(&out));
        assert!(text(&out).contains(says), "{build}: {}", text(&out));
        assert!(calls.is_empty() && installed == 0, "{build}: {calls}");
    }
    let (out, calls, installed) = run("ok", "ok", false);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!((calls.as_str(), installed), ("install\nstart\n", 4));
    assert!(text(&out).contains("installed binaries: this build's (sha256 checked)"));
    let (out, calls, _) = run("swapped", "ok", true);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("ERROR: the installed binaries are not the ones this build made"),
        "{}",
        text(&out)
    );
    assert_eq!(calls, "install\n", "the units are not started");
}

/// Lot 1.10: lab-vm.yml's guest loads the object its host build made and
/// its evidence names, through nn-lab.sh's artefact check (no second
/// build in `sync`, the sha256 compared where the object is used), and
/// still downloads no other run's artefact (its token reads the
/// repository and nothing else).
#[test]
fn lab_vm_syncs_the_object_its_evidence_names() {
    let steps = steps();
    let host = step_running(&steps, "cargo --locked xtask build-ebpf --locked");
    let sync = step_running(&steps, "deploy/lab/nn-lab.sh sync");
    assert!(host < sync);
    let run = run_of(&steps[sync]);
    assert!(
        run.contains("NN_LAB_EBPF_ARTIFACT=\"$GITHUB_WORKSPACE/agent-ebpf/target/bpfel-unknown-none/release\""),
        "{run}"
    );
    assert!(
        run.contains("NN_LAB_EBPF_SHA256=$(cut -d' ' -f1 \"$GATE_OUT/ebpf-object.sha256\")"),
        "{run}"
    );
    assert!(run_of(&steps[host]).contains("tee \"$GATE_OUT/ebpf-object.sha256\""));
    assert!(step_using(&steps, "actions/download-artifact").is_empty());
}

/// Lot 1.10 (#604): `rpm-release-check FROM NEW` sends nothing to the guest
/// before the host has checked what it got: one package, key, checksum list
/// and signature in FROM, one package and list in NEW; FROM's key is the
/// repository's byte for byte, its SHA256SUMS carries a good signature by
/// install.sh's release key, and each package is the one its list names.
/// Each refusal is exit 1 before the guest is looked at.
#[test]
fn rpm_release_check_refuses_what_the_host_cannot_vouch_for() {
    let base = case_dir("rpm-release");
    let key = repo_root().join("deploy/release/RPM-GPG-KEY-northnarrow.asc");
    let mk = |name: &str, key_bytes: &[u8], sig: &str, rpm: &[u8], listed: Option<&[u8]>| {
        let from = base.join(name).join("from");
        let new = base.join(name).join("new");
        fs::create_dir_all(&from).unwrap();
        fs::create_dir_all(&new).unwrap();
        let rpm_name = "northnarrow-0.1.1-alpha-1.x86_64.rpm";
        fs::write(from.join(rpm_name), rpm).unwrap();
        fs::write(new.join(rpm_name), rpm).unwrap();
        fs::write(from.join("RPM-GPG-KEY-northnarrow.asc"), key_bytes).unwrap();
        let sums = format!(
            "{}  {rpm_name}\n",
            ebpf_guard::sha256_hex(listed.unwrap_or(rpm))
        );
        fs::write(from.join("SHA256SUMS"), &sums).unwrap();
        fs::write(new.join("SHA256SUMS"), &sums).unwrap();
        fs::write(from.join("SHA256SUMS.asc"), sig).unwrap();
        (from, new)
    };
    let real_key = fs::read(&key).unwrap();
    let run = |from: &Path, new: &Path| {
        nn_lab(
            &[
                "rpm-release-check",
                from.to_str().unwrap(),
                new.to_str().unwrap(),
            ],
            &[],
            "rpm-release-run",
        )
    };
    // NEW missing: usage
    let (from, _) = mk("usage", &real_key, "", b"rpm", None);
    let out = run(&from, &base.join("usage/none"));
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("usage: nn-lab.sh rpm-release-check FROM NEW"));
    // a key that is not the repository's
    let (from, new) = mk(
        "key",
        b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nother\n",
        "",
        b"rpm",
        None,
    );
    let out = run(&from, &new);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("is not deploy/release/RPM-GPG-KEY-northnarrow.asc: refused"));
    // two packages in FROM
    let (from, new) = mk("two", &real_key, "", b"rpm", None);
    fs::write(from.join("northnarrow-0.0.9-1.x86_64.rpm"), b"old").unwrap();
    let out = run(&from, &new);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("2 files northnarrow-*.x86_64.rpm"),
        "{}",
        text(&out)
    );
    if have("gpg") {
        // the checksum list not signed by the release key
        let (from, new) = mk("sig", &real_key, "not a signature\n", b"rpm", None);
        let out = run(&from, &new);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        assert!(
            text(&out).contains("no good signature by the release key"),
            "{}",
            text(&out)
        );
    }
    assert!(
        !text(&out).contains("guest is not running"),
        "refused before the guest: {}",
        text(&out)
    );
    // the release key named is install.sh's
    let nn_lab_text = read(NN_LAB);
    assert!(nn_lab_text.contains(
        "fpr=$(sed -n 's/^RELEASE_KEY_FPR=\\([0-9A-F]\\{40\\}\\)$/\\1/p' \"$REPO/deploy/install.sh\")"
    ));
    assert!(read("deploy/install.sh").contains("\nRELEASE_KEY_FPR="));
    // the guest side is the repository's script, every phase
    let body = nn_lab_fn("cmd_rpm_release_check");
    for phase in ["install", "boot", "remove"] {
        assert!(
            body.contains(&format!("release-rpm-check.sh {phase} ")),
            "phase {phase}"
        );
    }
    assert!(body.find("cmd_down").unwrap() < body.find("release-rpm-check.sh boot").unwrap());
}
