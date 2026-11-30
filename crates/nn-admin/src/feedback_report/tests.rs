//! The feedback report's privacy is tested, not promised: the field list is
//! the documented allowlist, a host full of personal data gives a report
//! with none of it (planted and random), the same input gives the same
//! report, and the code opens no socket.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use proptest::strategy::Strategy;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use serde_json::{Value, json};

use super::collect::{self, HostFiles, Paths};
use super::*;

/// 2026-11-30.
const TODAY: i64 = 20_787;

/// A rule of the catalogue (the exec-from-tmp rule).
fn some_rule() -> &'static str {
    nn_core::decision::catalogue::docs()
        .next()
        .map(|d| d.id)
        .expect("a catalogue")
}

/// Every JSON path of `v` (`[]` for a list's elements).
fn paths_of(v: &Value, at: &str, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let p = if at.is_empty() {
                    k.clone()
                } else {
                    format!("{at}.{k}")
                };
                paths_of(x, &p, out);
            }
        }
        Value::Array(a) => {
            let p = format!("{at}[]");
            if a.is_empty() {
                out.insert(p.clone());
            }
            for x in a {
                paths_of(x, &p, out);
            }
        }
        _ => {
            out.insert(at.to_string());
        }
    }
}

/// A report with every list filled.
fn full_report() -> Report {
    let rule = some_rule();
    let detection = json!({
        "ts": "2026-11-29T10:00:00.000000Z", "rule_id": rule, "sensor": "Exec",
        "response": "would have: KillProcess", "exe": "/usr/bin/dpkg",
        "principal": {"pid": 1, "comm": "dpkg", "uid": 0}
    });
    let beat = json!({
        "kind": "start", "ts": "2026-11-29T10:00:00Z", "run": "r1", "uptime_ms": 5,
        "version": env!("CARGO_PKG_VERSION"), "posture": "observing",
        "loss": [1, 0, 0, 0, 0, 0, 0, 0], "degradations": ["bpf_lsm: off"]
    });
    let inputs = Inputs {
        today: TODAY,
        os_release: Ok("ID=ubuntu\nVERSION_ID=\"24.04\"\n".into()),
        kernel_release: Ok("6.8.0-45-generic\n".into()),
        arch: Some("x86_64".into()),
        cpus: Ok(4),
        mem_total_kib: Ok(8 * 1024 * 1024),
        lsm: Ok("lockdown,capability,bpf".into()),
        btf: Ok(true),
        detections: Ok(vec![detection.to_string()]),
        heartbeats: Ok(vec![beat.to_string()]),
        manifest: Ok(
            json!({"detect_only": true, "deny_hooks": {"expected": 9, "attached": 9,
                "missing": [], "observe_missing": []}, "deny_self_test": "denied",
                "fallbacks": [], "missing": []})
            .to_string(),
        ),
        rule_policy: Ok(format!("alert {rule}\n")),
        samples: vec![
            Sample {
                at_ms: 0,
                cpu_ticks: 0,
                rss_kib: 40_960,
            },
            Sample {
                at_ms: 1000,
                cpu_ticks: 2,
                rss_kib: 40_960,
            },
        ],
        chain_lines: Some(vec![("audit".into(), true), ("heartbeat".into(), false)]),
    };
    build(&inputs, DEFAULT_DAYS)
}

#[test]
fn the_report_has_exactly_the_documented_fields() {
    let mut seen = BTreeSet::new();
    paths_of(&to_json(&full_report()), "", &mut seen);
    let listed: BTreeSet<String> = FIELDS.iter().map(|s| s.to_string()).collect();
    assert_eq!(listed.len(), FIELDS.len(), "a field listed twice");
    assert_eq!(
        seen, listed,
        "a field added or removed: update FIELDS and docs/FEEDBACK.md"
    );
}

#[test]
fn the_text_and_the_json_carry_the_same_fields() {
    let r = full_report();
    let text = render_text(&r);
    for f in FIELDS {
        let flat = f.replace("[]", "");
        let leaf = flat.rsplit('.').next().unwrap_or(&flat);
        assert!(text.contains(leaf), "the text lacks {f}");
    }
    assert_eq!(r.northnarrow.response_mode, "detect-only");
    let file: Value = serde_json::from_str(&render_json(&r)).expect("json");
    assert_eq!(file["report"], to_json(&r));
    assert!(text.starts_with(&"=".repeat(74)), "the notice comes first");
    assert!(text.contains("NO personal data") && text.contains(DISCUSSION_URL));
}

// ------------------------------------------------------------ planted PII

/// The personal data planted in the fixture host: none may reach a report.
const PLANTED: &[&str] = &[
    "alice",
    "zqxuser",
    "/home/",
    "id_rsa",
    "laptop",
    "corp.example",
    "example.com",
    "alice@example.com",
    "10.20.30.40",
    "fe80::1",
    "52:54:00:12:34:56",
    "0123456789abcdef0123456789abcdef",
    "deadbeefdeadbeefdeadbeefdeadbeef",
    "sk-SECRET-TOKEN",
    "Authorization",
    "hunter2",
    "pod-zqx-db-7f9c",
    "zqx-container",
    "acme",
    "31337",
    "SECRET_ENV",
    "/srv/zqx",
    "custom-zqx",
    "zqxlsm",
    "zqx-distro",
];

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    std::fs::write(p, text).expect("write");
}

/// A host whose every file is full of personal data.
/// The host's files under a fixture's root: `/proc/x` is `<root>/proc/x`.
struct Rooted(std::path::PathBuf);

impl Rooted {
    fn at(&self, path: &Path) -> std::path::PathBuf {
        self.0.join(path.strip_prefix("/").unwrap_or(path))
    }
}

impl HostFiles for Rooted {
    fn read_to_string(&self, path: &Path) -> std::io::Result<String> {
        std::fs::read_to_string(self.at(path))
    }

    fn read_link(&self, path: &Path) -> std::io::Result<std::path::PathBuf> {
        std::fs::read_link(self.at(path))
    }

    fn read_dir(&self, path: &Path) -> std::io::Result<Vec<String>> {
        std::fs::read_dir(self.at(path)).map(|d| {
            d.filter_map(Result::ok)
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
    }

    fn exists(&self, path: &Path) -> std::io::Result<bool> {
        self.at(path).try_exists()
    }
}

fn pii_host() -> (tempfile::TempDir, Paths, Rooted) {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();
    write(
        &root,
        "etc/os-release",
        "NAME=\"Acme Linux on alice-laptop\"\nID=zqx-distro\nVERSION_ID=\"alice-1\"\n\
         PRETTY_NAME=\"alice@example.com laptop\"\nHOME_URL=\"https://corp.example.com\"\n",
    );
    write(&root, "etc/hostname", "alice-laptop.corp.example.com\n");
    write(
        &root,
        "etc/machine-id",
        "0123456789abcdef0123456789abcdef\n",
    );
    write(&root, "proc/sys/kernel/hostname", "alice-laptop\n");
    write(
        &root,
        "proc/sys/kernel/osrelease",
        "6.8.0-45-custom-zqx-alice-laptop\n",
    );
    write(
        &root,
        "proc/sys/kernel/random/boot_id",
        "deadbeefdeadbeefdeadbeefdeadbeef\n",
    );
    write(&root, "proc/meminfo", "MemTotal:       16303412 kB\n");
    write(&root, "sys/devices/system/cpu/online", "0-7\n");
    write(
        &root,
        "sys/kernel/security/lsm",
        "lockdown,capability,zqxlsm,alice,bpf\n",
    );
    write(&root, "sys/kernel/btf/vmlinux", "");
    let rule = some_rule();
    let mut detections = String::new();
    for (i, (exe, comm, file, response, rule_id)) in [
        (
            Some("/home/alice/bin/zqxuser-tool"),
            "alice-backup",
            Some("/home/alice/.ssh/id_rsa"),
            "would have: KillProcess",
            rule,
        ),
        (
            Some("/usr/bin/bash"),
            "bash",
            Some("/srv/zqx/secrets.env"),
            "KillProcess",
            "NN-L-alice-999",
        ),
        (None, "pod-zqx-db-7f9c", None, "none", rule),
        (
            Some("/var/lib/docker/overlay2/zqx-container/usr/bin/curl"),
            "curl",
            None,
            "none",
            rule,
        ),
        (
            Some("/usr/bin/../../home/alice/sh"),
            "sh",
            None,
            "none",
            rule,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let r = json!({
            "id": i, "ts": "2026-11-29T23:59:59.999999Z", "sensor": "Exec",
            "path": "Rule", "rule_id": rule_id,
            "rule_name": "curl -H 'Authorization: Bearer sk-SECRET-TOKEN' http://10.20.30.40/",
            "severity": "High", "confidence": 1.0, "mitre": {"tactic": [], "technique": []},
            "principal": {"pid": 31337, "comm": comm, "uid": 31337, "ppid": 1},
            "exe": exe, "file": file, "response": response,
            "detection_type": "alice@example.com fe80::1 52:54:00:12:34:56",
            "status": "Open", "posture_at": "Observing",
            "cmdline": "mysql -u root -phunter2 SECRET_ENV=acme",
            "container": "zqx-container", "agent_sig": "deadbeefdeadbeefdeadbeefdeadbeef",
        });
        detections.push_str(&format!("{r}\n"));
    }
    write(
        &root,
        "var/lib/northnarrow/detections/detections.jsonl",
        &detections,
    );
    let beat = |kind: &str, ts: &str| {
        json!({
            "kind": kind, "seq": 1, "ts": ts,
            "agent_id": "0123456789abcdef0123456789abcdef", "run": "alice-run",
            "boot_id": "deadbeefdeadbeefdeadbeefdeadbeef", "uptime_ms": 7_200_000,
            "interval_secs": 60, "version": "0.0.0-alice", "posture": "alice",
            "degradations": ["exec_sensor: /home/alice/x failed", "alice: hunter2",
                "/srv/zqx: 10.20.30.40"],
            "decision_rounds": 31337, "decision_since_last_ms": 1, "loss": [3, null, 0],
            "actions": {"intents": 0, "outcomes": 0, "unwritten": 0,
                "interrupted_at_boot": 0, "in_flight": 0},
            "heads": [{"chain": "audit", "hash": "deadbeefdeadbeefdeadbeefdeadbeef"}],
            "stop_reason": "alice@example.com",
        })
        .to_string()
    };
    write(
        &root,
        "var/lib/northnarrow/heartbeat.jsonl",
        &format!(
            "{}\n{}\nnot json alice\n",
            beat("start", "2026-11-28T08:00:00Z"),
            beat("beat", "2026-11-29T08:00:00Z")
        ),
    );
    let manifest = json!({
        "agent_version": "0.0.0-alice", "kernel": "6.8.0-alice-laptop",
        "detect_only": false, "deny_self_test": "inconclusive: /home/alice",
        "deny_hooks": {"expected": 9, "attached": 8,
            "missing": ["file_open: /home/alice"], "observe_missing": []},
        "degradations": ["alice: hunter2"], "fallbacks": ["zqx-container"],
        "missing": [], "host_hardening": [{"id": "alice", "status": "x", "value": "10.20.30.40"}],
    });
    write(
        &root,
        "etc/northnarrow/audit.log",
        &format!(
            "{}\n{}\n",
            json!({"op": "capability_manifest", "extra": manifest, "client_comm": "alice",
                "key_fp": "deadbeefdeadbeefdeadbeefdeadbeef"}),
            json!({"op": "unlock", "extra": {"deny_self_test": "denied", "detect_only": true},
                "client_comm": "alice"})
        ),
    );
    write(
        &root,
        "etc/northnarrow/rule-policy.local",
        &format!(
            "alert {rule}\nexempt {rule} uid 31337\nexempt {rule} unit zqx-container.service\n"
        ),
    );
    // an agent process: its exe link, stat and status
    let pid = root.join("proc/4242");
    std::fs::create_dir_all(&pid).expect("mkdir");
    std::os::unix::fs::symlink("/usr/local/bin/northnarrow-agent", pid.join("exe")).expect("link");
    write(
        &root,
        "proc/4242/stat",
        "4242 (alice) S 1 1 1 0 -1 0 0 0 0 0 150 50 0 0 20 0 1 0 1 1 1\n",
    );
    write(
        &root,
        "proc/4242/status",
        "Name:\talice\nVmRSS:\t   51200 kB\n",
    );
    // a process that is not ours: never sampled
    let other = root.join("proc/777");
    std::fs::create_dir_all(&other).expect("mkdir");
    std::os::unix::fs::symlink("/usr/bin/bash", other.join("exe")).expect("link");
    write(
        &root,
        "proc/777/stat",
        "777 (bash) S 1 1 1 0 -1 0 0 0 0 0 9000 9000 0 0 20 0 1 0 1 1 1\n",
    );
    write(
        &root,
        "proc/4242/cgroup",
        "0::/system.slice/northnarrow-agent.service\n",
    );
    write(
        &root,
        "proc/777/cgroup",
        "0::/user.slice/user-31337.slice/session-zqx.scope\n",
    );
    write(
        &root,
        "proc/777/status",
        "Name:\tbash\nVmRSS:\t 9999999 kB\n",
    );
    let paths = Paths {
        detections: root.join("var/lib/northnarrow/detections/detections.jsonl"),
        heartbeat: root.join("var/lib/northnarrow/heartbeat.jsonl"),
        audit_log: root.join("etc/northnarrow/audit.log"),
        rule_policy: root.join("etc/northnarrow/rule-policy.local"),
    };
    (dir, paths, Rooted(root))
}

fn assert_clean(what: &str, text: &str, planted: &[String]) {
    let lower = text.to_lowercase();
    for p in planted {
        assert!(
            !lower.contains(&p.to_lowercase()),
            "{what}: a planted value reached the report (#{} of the list)",
            planted.iter().position(|x| x == p).unwrap_or(0)
        );
    }
}

#[test]
fn a_host_full_of_personal_data_gives_a_report_without_any() {
    let (_dir, paths, files) = pii_host();
    let mut inputs = collect::collect(&files, &paths, TODAY, 2, Duration::ZERO);
    inputs.chain_lines = Some(vec![
        ("/home/alice/audit.log".into(), false),
        ("audit".into(), false),
    ]);
    // the fixture was read: the report is not empty by accident
    assert_eq!(inputs.detections.as_ref().map(Vec::len), Ok(5));
    assert_eq!(inputs.samples.len(), 2);
    let r = build(&inputs, DEFAULT_DAYS);
    assert_eq!(
        r.activity
            .iter()
            .map(|a| a.alerted + a.denied + a.would_deny)
            .sum::<u64>(),
        5
    );
    assert_eq!(r.host.kernel.as_ref().map(Built::as_str), Some("6.8.0-45"));
    assert_eq!(r.host.distro, OTHER);
    assert_eq!(r.host.distro_version, None);
    assert_eq!(
        r.host.lsms,
        vec!["lockdown", "capability", OTHER, OTHER, "bpf"]
    );
    assert_eq!(r.host.cpus, Some(8));
    assert_eq!(r.host.ram, "8-16 GiB");
    assert_eq!(r.health.restarts, 1);
    assert_eq!(r.health.rss_mib_p50, Some(50));
    assert_eq!(r.health.rss_mib_p99, Some(50));
    // utime + stime of our process only
    assert_eq!(inputs.samples[0].cpu_ticks, 200);
    assert_eq!(r.northnarrow.response_mode, "enforce");
    assert_eq!(
        r.activity.iter().filter(|a| a.rule == OTHER).count(),
        1,
        "a rule id of no catalogue is `other`"
    );
    assert_eq!(r.northnarrow.posture, OTHER);
    assert_eq!(r.northnarrow.agent_version, "different");
    assert_eq!(r.northnarrow.deny_self_test, "inconclusive");
    assert_eq!(r.northnarrow.rule_modes.len(), 1);
    assert!(r.chains.checked);
    assert_eq!(
        r.chains.verify_failures,
        vec![
            ChainFailure {
                chain: "audit",
                count: 1
            },
            ChainFailure {
                chain: OTHER,
                count: 1
            },
        ]
    );
    // only `/usr/bin/bash` is a named actor
    let named: Vec<_> = r.activity.iter().filter_map(|a| a.actor).collect();
    assert_eq!(named, vec!["bash"]);
    let planted: Vec<String> = PLANTED.iter().map(|s| s.to_string()).collect();
    assert_clean("text", &render_text(&r), &planted);
    assert_clean("json", &render_json(&r), &planted);
}

#[test]
fn the_same_host_gives_the_same_report() {
    let (_dir, paths, files) = pii_host();
    let a = build(
        &collect::collect(&files, &paths, TODAY, 0, Duration::ZERO),
        7,
    );
    let b = build(
        &collect::collect(&files, &paths, TODAY, 0, Duration::ZERO),
        7,
    );
    assert_eq!(a, b);
    assert_eq!(render_text(&a), render_text(&b));
    assert_eq!(render_json(&a), render_json(&b));
}

/// A token no word of the report contains (`zqx` + letters and digits).
fn token() -> impl Strategy<Value = String> {
    "zqx[a-z0-9]{4,10}"
}

/// Random personal data planted in every raw input never reaches the
/// report: 128 cases (proptest's runner, no regression file in the tree).
#[test]
fn random_personal_data_never_reaches_the_report() {
    let mut runner = TestRunner::new(Config {
        cases: 128,
        failure_persistence: None,
        ..Config::default()
    });
    let strategy = (
        (token(), token(), token(), token()),
        proptest::array::uniform4(1u8..=254),
        40_000u32..=60_000,
        proptest::sample::select(vec!["none", "KillProcess", "would have: KillProcess"]),
    );
    let outcome = runner.run(&strategy, |((user, host, container, secret), octets, uid, response)| {
        let ip = format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]);
        let email = format!("{user}@{host}.example.org");
        let rule = some_rule();
        let rec = json!({
            "ts": "2026-11-30T00:00:00Z", "rule_id": format!("{rule}{user}"),
            "rule_name": format!("ssh {user}@{ip} --token {secret}"),
            "exe": format!("/home/{user}/bin/{container}"), "file": format!("/srv/{host}/{secret}"),
            "principal": {"pid": uid, "comm": container.clone(), "uid": uid},
            "response": response, "sensor": "Exec", "detection_type": email.clone(),
        });
        let rec2 = json!({
            "ts": "2026-11-30T00:00:00Z", "rule_id": rule,
            "principal": {"pid": 1, "comm": user.clone(), "uid": uid}, "response": "none",
        });
        let beat = json!({
            "kind": "start", "ts": "2026-11-30T00:00:00Z", "run": host.clone(),
            "version": secret.clone(), "posture": user.clone(), "uptime_ms": 1,
            "degradations": [format!("{user}: {ip}"), format!("exec_sensor: {secret}")],
            "loss": [1],
        });
        let inputs = Inputs {
            today: TODAY,
            os_release: Ok(format!("ID={host}\nVERSION_ID={user}\nNAME={email}\n")),
            kernel_release: Ok(format!("6.1.0-{host}-{user}")),
            arch: Some(user.clone()),
            cpus: Ok(2),
            mem_total_kib: Ok(1),
            lsm: Ok(format!("{user},bpf,{container}")),
            btf: Ok(false),
            detections: Ok(vec![rec.to_string(), rec2.to_string()]),
            heartbeats: Ok(vec![beat.to_string()]),
            manifest: Ok(
                json!({"deny_self_test": secret.clone(), "deny_hooks": {"missing": [user.clone()]}})
                    .to_string(),
            ),
            rule_policy: Ok(format!("exempt {rule} uid {uid}\n{secret}\n")),
            samples: Vec::new(),
            chain_lines: Some(vec![(user.clone(), false)]),
        };
        let r = build(&inputs, 7);
        let planted = [user, host, container, secret, ip, email, uid.to_string()];
        let text = render_text(&r);
        let file = render_json(&r);
        for (i, p) in planted.iter().enumerate() {
            if text.contains(p.as_str()) || file.contains(p.as_str()) {
                return Err(TestCaseError::fail(format!(
                    "planted value #{i} of the case reached the report"
                )));
            }
        }
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// ------------------------------------------------------------ no socket

#[test]
fn no_socket_in_the_feedback_code() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let files = [
        dir.join("feedback_report.rs"),
        dir.join("feedback_report/collect.rs"),
        dir.join("feedback_report/invite.rs"),
    ];
    // a socket, a network type, a program run, the admin socket's client
    let forbidden = [
        "std::net",
        "TcpStream",
        "TcpListener",
        "UdpSocket",
        "UnixStream",
        "UnixListener",
        "UnixDatagram",
        "socket(",
        "connect(",
        "Command",
        "admin_cli",
        "transport",
        "reqwest",
        "ureq",
    ];
    // the command's own function in cli.rs: no socket, no program run (it
    // verifies the chains on disk through `admin_cli`'s local verifier)
    let cli = std::fs::read_to_string(dir.join("cli.rs")).expect("cli.rs");
    let body = cli
        .split("\nfn feedback_report_cmd<")
        .nth(1)
        .and_then(|b| b.split("\n}\n").next())
        .expect("feedback_report_cmd in cli.rs");
    for line in body.lines() {
        let code = line.split("//").next().unwrap_or("");
        for word in &forbidden[..forbidden.len() - 4] {
            if *word != "admin_cli" {
                assert!(!code.contains(word), "cli.rs feedback_report_cmd: `{word}`");
            }
        }
        assert!(
            !code.contains("read_status") && !code.contains("socket"),
            "cli.rs: {line}"
        );
    }
    for f in &files {
        let text = std::fs::read_to_string(f).expect("source");
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for word in forbidden {
                assert!(
                    !code.contains(word),
                    "{}:{}: `{word}` in the feedback code",
                    f.display(),
                    n + 1
                );
            }
        }
    }
}

// ------------------------------------------------------------ the lists

#[test]
fn kernel_releases_keep_numbers_and_known_flavours_only() {
    let k = |s: &str| kernel_version(s).map(|b| b.0);
    assert_eq!(k("6.8.0-45-generic"), Some("6.8.0-45-generic".into()));
    assert_eq!(k("6.12.12+bpo-cloud-amd64"), Some("6.12.12".into()));
    assert_eq!(
        k("6.1.0-27-cloud-amd64"),
        Some("6.1.0-27-cloud-amd64".into())
    );
    assert_eq!(
        k("5.14.0-427.13.1.el9_4.x86_64"),
        Some("5.14.0-427.13.1.el9".into())
    );
    assert_eq!(k("7.0.0-7-generic\n"), Some("7.0.0-7-generic".into()));
    assert_eq!(k("6.8.0-alice"), Some("6.8.0".into()));
    assert_eq!(k("6.8.0-45-generic-alice"), Some("6.8.0-45".into()));
    assert_eq!(k("6.8.0-45.alice.el9"), Some("6.8.0-45.el9".into()));
    assert_eq!(k("alice"), None);
    assert_eq!(k(""), None);
    assert_eq!(k("12345.6"), None);
}

#[test]
fn distro_and_version_come_from_the_lists() {
    assert_eq!(distro_version(Some("VERSION_ID=abc")), None);
    assert_eq!(distro_version(Some("VERSION_ID=1.a")), None);
    assert_eq!(numbers("1.22.333", 3), Some("1.22.333".into()));
    assert_eq!(numbers("1.2.3.4", 3), None);
    assert_eq!(numbers("12345", 3), None);
    let os = |t: &str| (distro(Some(t)), distro_version(Some(t)).map(|b| b.0));
    assert_eq!(
        os("ID=ubuntu\nVERSION_ID=\"24.04\""),
        ("ubuntu", Some("24.04".into()))
    );
    assert_eq!(
        os("ID=debian\nVERSION_ID='13'"),
        ("debian", Some("13".into()))
    );
    assert_eq!(
        os("ID=\"rhel\"\nVERSION_ID=9.4"),
        ("rhel", Some("9.4".into()))
    );
    assert_eq!(os("ID=alice\nVERSION_ID=24.04-alice"), (OTHER, None));
    assert_eq!(os("VERSION_ID=1.2.3.4"), (UNKNOWN, None));
    assert_eq!(distro(None), UNKNOWN);
}

#[test]
fn ram_cpu_and_uptime_are_classes() {
    let gib = 1024 * 1024;
    assert_eq!(ram_class(None), UNKNOWN);
    assert_eq!(ram_class(Some(gib - 1)), "under 2 GiB");
    assert_eq!(ram_class(Some(2 * gib)), "2-4 GiB");
    assert_eq!(ram_class(Some(4 * gib - 1)), "2-4 GiB");
    assert_eq!(ram_class(Some(4 * gib)), "4-8 GiB");
    assert_eq!(ram_class(Some(8 * gib)), "8-16 GiB");
    assert_eq!(ram_class(Some(16 * gib)), "16-32 GiB");
    assert_eq!(ram_class(Some(32 * gib)), "32-64 GiB");
    assert_eq!(ram_class(Some(64 * gib)), "64-128 GiB");
    assert_eq!(ram_class(Some(128 * gib)), "128 GiB or more");
    assert_eq!(collect::cpu_count("0-3,6\n"), Some(5));
    assert_eq!(collect::cpu_count("0"), Some(1));
    assert_eq!(collect::cpu_count("3-1"), None);
    assert_eq!(collect::cpu_count(""), None);
    assert_eq!(
        collect::mem_total("MemFree: 1 kB\nMemTotal:  42 kB\n"),
        Some(42)
    );
    let h = 3_600_000;
    assert_eq!(uptime_bucket(None), UNKNOWN);
    assert_eq!(uptime_bucket(Some(h - 1)), "under 1 hour");
    assert_eq!(uptime_bucket(Some(h)), "1 hour to 1 day");
    assert_eq!(uptime_bucket(Some(24 * h)), "1 to 7 days");
    assert_eq!(uptime_bucket(Some(7 * 24 * h)), "7 to 30 days");
    assert_eq!(uptime_bucket(Some(30 * 24 * h)), "30 days or more");
}

#[test]
fn an_actor_is_named_only_from_the_index_in_a_standard_directory() {
    use collect::actor;
    assert_eq!(
        actor(Some("/usr/bin/dpkg"), None),
        ("package_manager", Some("dpkg"))
    );
    assert_eq!(
        actor(Some("/usr/lib/systemd/systemd-journald"), Some("x")),
        ("system_service", Some("systemd-journald"))
    );
    assert_eq!(
        actor(Some("/usr/bin/python3.12"), None),
        ("interpreter", Some("python3"))
    );
    assert_eq!(actor(Some("/usr/bin/python3.x"), None), (OTHER, None));
    assert_eq!(
        actor(Some("/usr/sbin/runc"), None),
        ("container_runtime", Some("runc"))
    );
    assert_eq!(actor(Some("/bin/sh"), None), ("shell", Some("sh")));
    assert_eq!(actor(Some("/usr/bin/curl"), None), (OTHER, Some("curl")));
    // outside the standard directories, or not in the index: no name
    assert_eq!(actor(Some("/tmp/dpkg"), Some("dpkg")), (OTHER, None));
    assert_eq!(actor(Some("/usr/local/bin/dpkg"), None), (OTHER, None));
    assert_eq!(actor(Some("/usr/bin/alice-tool"), None), (OTHER, None));
    assert_eq!(actor(Some("/usr/bin/../../tmp/bash"), None), (OTHER, None));
    assert_eq!(actor(Some("/usr/bin/./bash"), None), (OTHER, None));
    assert_eq!(actor(Some("bash"), None), (OTHER, None));
    // the process's own name gives a class, never a name
    assert_eq!(actor(None, Some("bash")), ("shell", None));
    assert_eq!(actor(None, Some("alice")), (OTHER, None));
    assert_eq!(actor(None, None), (OTHER, None));
}

#[test]
fn detections_are_counted_by_what_the_agent_did_within_the_window() {
    let rule = some_rule();
    let rec = |ts: &str, response: &str, sensor: &str, uid: u64, extra: u64| {
        json!({"ts": ts, "rule_id": rule, "response": response, "sensor": sensor,
            "principal": {"uid": uid, "comm": "x"}, "suppressed_before": extra})
        .to_string()
    };
    let inputs = Inputs {
        today: TODAY,
        detections: Ok(vec![
            rec(
                "2026-11-30T23:59:59Z",
                "would have: KillProcess",
                "Exec",
                0,
                0,
            ),
            rec(
                "2026-11-30T00:00:00Z",
                "suppressed (detect-only)",
                "Exec",
                0,
                2,
            ),
            rec("2026-11-24T00:00:00Z", "KillProcess", "Exec", 0, 0),
            rec(
                "2026-11-24T00:00:00Z",
                "KillProcess (already gone)",
                "Exec",
                0,
                0,
            ),
            rec("2026-11-29T00:00:00Z", "none", "AntiTamper", 0, 0),
            rec("2026-11-29T00:00:00Z", "none", "File", 0, 0),
            rec("2026-11-29T00:00:00Z", "none", "File", 1000, 0),
            // outside the window: a day too old, a day ahead, no date
            rec("2026-11-23T23:59:59Z", "none", "File", 0, 0),
            rec("2026-12-01T00:00:00Z", "none", "File", 0, 0),
            rec("not a date", "none", "File", 0, 0),
            "{not json".to_string(),
        ]),
        ..Inputs::default()
    };
    let r = build(&inputs, 7);
    let row = |user: &str| {
        r.activity
            .iter()
            .find(|a| a.user == user)
            .map(|a| (a.would_deny, a.denied, a.alerted))
    };
    assert_eq!(row("root"), Some((4, 3, 1)));
    assert_eq!(row("non-root"), Some((0, 0, 1)));
    assert_eq!(r.activity.len(), 2);
    let one_day = build(&inputs, 1);
    assert_eq!(
        one_day
            .activity
            .iter()
            .map(|a| a.would_deny + a.denied + a.alerted)
            .sum::<u64>(),
        4
    );
    assert_eq!(build(&inputs, 0).days, 1);
    assert_eq!(build(&inputs, 99).days, MAX_DAYS);
}

#[test]
fn health_counts_runs_drops_and_degradation_codes() {
    let beat = |kind: &str, run: &str, loss: Value, degs: Value, up: u64| {
        json!({"kind": kind, "ts": "2026-11-30T01:00:00Z", "run": run, "loss": loss,
            "degradations": degs, "uptime_ms": up, "posture": "alerted"})
        .to_string()
    };
    let inputs = Inputs {
        today: TODAY,
        heartbeats: Ok(vec![
            beat("start", "a", json!([1, 0]), json!(["bpf_lsm: x"]), 1),
            beat(
                "beat",
                "a",
                json!([5, 2]),
                json!(["bpf_lsm: x", "zz: y"]),
                2,
            ),
            beat(
                "start",
                "b",
                json!([1, null, 0, 0, 0, 0, 0, 0, 9]),
                json!([]),
                3,
            ),
            beat("stop", "b", json!([4]), json!(["bpf_lsm: x", "nocolon"]), 4),
        ]),
        manifest: Ok(
            json!({"deny_hooks": {"missing": ["a", "b"], "observe_missing": ["c"]},
                "fallbacks": ["d"], "missing": [], "detect_only": false})
            .to_string(),
        ),
        ..Inputs::default()
    };
    let r = build(&inputs, 7);
    assert_eq!(r.health.restarts, 2);
    assert_eq!(r.health.event_drops.len(), 8);
    assert_eq!(
        r.health.event_drops[0],
        EventDrop {
            stage: "kernel ring",
            count: 9
        }
    );
    assert_eq!(r.health.event_drops[1].count, 2);
    assert_eq!(
        r.health.degradations,
        vec![
            Degradation {
                code: "bpf_lsm",
                runs: 2
            },
            Degradation {
                code: OTHER,
                runs: 2
            },
        ]
    );
    assert_eq!(
        r.health
            .attach_errors
            .iter()
            .map(|a| (a.code, a.count))
            .collect::<Vec<_>>(),
        vec![
            ("deny_hook_missing", 2),
            ("observe_hook_missing", 1),
            ("source_on_fallback", 1),
            ("source_missing", 0),
        ]
    );
    assert_eq!(r.health.uptime, "under 1 hour");
    assert_eq!(r.northnarrow.posture, "alerted");
    assert_eq!(r.northnarrow.response_mode, "enforce");
    // no beats: no drops listed, unknowns
    let empty = build(
        &Inputs {
            today: TODAY,
            ..Inputs::default()
        },
        7,
    );
    assert!(empty.health.event_drops.is_empty());
    assert_eq!(empty.health.uptime, UNKNOWN);
    assert_eq!(empty.northnarrow.agent_version, UNKNOWN);
    assert_eq!(empty.northnarrow.response_mode, UNKNOWN);
    assert!(!empty.chains.checked);
    assert_eq!(empty.host.bpf_lsm, UNKNOWN);
}

#[test]
fn cpu_and_memory_percentiles_from_the_samples() {
    let s = |at_ms, cpu_ticks, rss_kib| Sample {
        at_ms,
        cpu_ticks,
        rss_kib,
    };
    // 10 ticks in 1 s = 10 %; 50 in 1 s = 50 %; a zero interval is skipped
    let samples = [
        s(0, 0, 1024),
        s(1000, 10, 2048),
        s(2000, 60, 4096),
        s(2000, 70, 4096),
    ];
    let (cpu, rss) = sample_stats(&samples);
    assert_eq!(cpu, Some((10.0, 50.0)));
    assert_eq!(rss, Some((2, 4)));
    assert_eq!(sample_stats(&[]), (None, None));
    assert_eq!(sample_stats(&[s(0, 5, 1024)]), (None, Some((1, 1))));
    assert_eq!(
        percentiles(&(1..=100).collect::<Vec<u64>>()),
        Some((50, 99))
    );
    assert_eq!(percentiles(&[7]), Some((7, 7)));
}

#[test]
fn days_round_trip() {
    for d in [-1, 0, 59, 60, 365, 11_016, TODAY, 2_932_896] {
        let b = Built::day(d);
        assert_eq!(day_of(b.as_str()), Some(d), "{}", b.as_str());
    }
    assert_eq!(Built::day(TODAY).as_str(), "2026-11-30");
    assert_eq!(day_of("2026-13-01"), None);
    assert_eq!(day_of("2026-12-00"), None);
    assert_eq!(day_of("2026/12/01"), None);
    assert_eq!(day_of("2026-1"), None);
}

#[test]
fn our_processes_are_found_by_their_unit() {
    use collect::in_own_unit;
    assert!(in_own_unit("0::/system.slice/northnarrow-agent.service\n"));
    assert!(in_own_unit(
        "0::/northnarrow.slice/northnarrow-watchdog.service"
    ));
    assert!(in_own_unit(
        "12:pids:/system.slice/northnarrow-agent.service\n0::/x"
    ));
    // a cgroup below the unit (a worker's) is the unit's
    assert!(in_own_unit(
        "0::/system.slice/northnarrow-agent.service/worker"
    ));
    assert!(!in_own_unit(
        "0::/user.slice/northnarrow-agent.service.scope"
    ));
    assert!(!in_own_unit("0::/system.slice/cron.service"));
    assert!(!in_own_unit(""));
}

#[test]
fn rule_ids_come_from_the_catalogue() {
    for d in nn_core::decision::catalogue::docs() {
        assert_eq!(rule_word(d.id), d.id);
    }
    assert_eq!(rule_word("NN-L-alice-999"), OTHER);
    assert_eq!(rule_word(""), OTHER);
}

#[test]
fn the_bpf_lsm_is_active_only_when_listed() {
    let with = |lsm: &str| {
        build(
            &Inputs {
                today: TODAY,
                lsm: Ok(lsm.into()),
                ..Inputs::default()
            },
            7,
        )
        .host
        .bpf_lsm
    };
    assert_eq!(with("lockdown,capability,bpf"), "active");
    assert_eq!(with("lockdown,capability,apparmor"), "not active");
    assert_eq!(with("lockdown,bpfx"), "not active");
}

#[test]
fn a_chain_is_read_from_its_oldest_archive_to_its_active_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let active = dir.path().join("heartbeat.jsonl");
    std::fs::write(nn_evidence::chainlog::archive_path_for(&active, 1), "one\n").expect("a1");
    std::fs::write(nn_evidence::chainlog::archive_path_for(&active, 2), "two\n").expect("a2");
    let lines = |v: &[&str]| Ok(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    // the active file is part of the chain: unread, the chain is unread
    assert_eq!(
        collect::chain_lines(&active),
        Err(std::io::ErrorKind::NotFound)
    );
    std::fs::write(&active, "").expect("active");
    assert_eq!(collect::chain_lines(&active), lines(&["one", "two"]));
    std::fs::write(&active, "three\n").expect("active");
    assert_eq!(
        collect::chain_lines(&active),
        lines(&["one", "two", "three"])
    );
}

#[test]
fn rule_modes_never_carry_exemptions() {
    // no file: the built-in policy; a file that cannot be read: unknown
    let builtin = rule_modes(Err(&std::io::ErrorKind::NotFound));
    assert_eq!(builtin, rule_modes(Ok("")));
    assert!(rule_modes(Err(&std::io::ErrorKind::PermissionDenied)).is_empty());
    let rule = some_rule();
    let modes = rule_modes(Ok(
        format!("alert {rule}\nexempt {rule} uid 4242\n").as_str()
    ));
    assert_eq!(
        modes,
        vec![RuleMode {
            rule,
            mode: "alert"
        }]
    );
    assert!(
        rule_modes(Ok("this is not a policy\n"))
            .iter()
            .all(|m| m.rule != OTHER)
    );
}

// ------------------------------------------------------------ invitation

/// The line `invite::take` gives (an error: none).
fn shown(files: &invite::Files, json: bool, terminal: bool, today: i64) -> Option<&'static str> {
    invite::take(files, json, terminal, today).ok().flatten()
}

fn home() -> (tempfile::TempDir, invite::Files) {
    let dir = tempfile::tempdir().expect("tempdir");
    let files = invite::Files {
        home: Some(dir.path().to_path_buf()),
        system_config: dir.path().join("system.conf"),
    };
    (dir, files)
}

#[test]
fn the_invitation_is_due_once_a_week_on_a_terminal_only() {
    use invite::due;
    assert!(due(true, false, true, None, TODAY));
    assert!(!due(false, false, true, None, TODAY), "switched off");
    assert!(!due(true, true, true, None, TODAY), "--json");
    assert!(!due(true, false, false, None, TODAY), "not a terminal");
    assert!(!due(true, false, true, Some(TODAY), TODAY));
    assert!(!due(true, false, true, Some(TODAY - 6), TODAY));
    assert!(due(true, false, true, Some(TODAY - 7), TODAY));
    // a clock set back: shown again, once
    assert!(due(true, false, true, Some(TODAY + 3), TODAY));
}

#[test]
fn the_invitation_shows_then_waits_a_week() {
    let (_d, files) = home();
    assert_eq!(shown(&files, false, true, TODAY), Some(invite::LINE));
    assert_eq!(shown(&files, false, true, TODAY), None);
    assert_eq!(shown(&files, false, true, TODAY + 6), None);
    assert_eq!(shown(&files, false, true, TODAY + 7), Some(invite::LINE));
    assert_eq!(shown(&files, true, true, TODAY + 30), None, "--json");
    assert_eq!(shown(&files, false, false, TODAY + 30), None, "a pipe");
}

#[test]
fn stop_asking_and_ask_again() {
    let (_d, files) = home();
    let written = invite::set_asking(&files, false).expect("stop");
    assert!(written.ends_with(".config/nn-admin/nn-admin.conf"));
    assert!(!invite::asking(&files).expect("read"));
    assert_eq!(shown(&files, false, true, TODAY), None);
    invite::set_asking(&files, true).expect("again");
    assert!(invite::asking(&files).expect("read"));
    assert_eq!(shown(&files, false, true, TODAY), Some(invite::LINE));
    // the key once, other lines kept
    let text = std::fs::read_to_string(&written).expect("conf");
    assert_eq!(text.matches(invite::KEY).count(), 1);
}

#[test]
fn the_host_setting_applies_unless_the_user_chose() {
    let (_d, files) = home();
    std::fs::write(&files.system_config, "feedback_invite = off\n").expect("write");
    assert!(!invite::asking(&files).expect("read"));
    assert_eq!(shown(&files, false, true, TODAY), None);
    invite::set_asking(&files, true).expect("again");
    assert!(invite::asking(&files).expect("read"));
    assert_eq!(
        invite::setting("a = b\nfeedback_invite=on\nfeedback_invite = \"no\""),
        Some(false)
    );
    assert_eq!(invite::setting("feedback_invite = maybe"), None);
}

#[test]
fn the_invitation_never_writes_below_a_home_that_is_not_this_users() {
    // as root every directory is "ours": the case is for a user's run
    if rustix::process::geteuid().is_root() {
        return;
    }
    let files = invite::Files {
        // root's, and writable by every user (sticky): only the owner check
        // refuses it
        home: Some(std::path::PathBuf::from("/tmp")),
        system_config: std::path::PathBuf::from("/nonexistent"),
    };
    assert_eq!(shown(&files, false, true, TODAY), None);
    assert!(invite::set_asking(&files, false).is_err());
}

#[test]
fn the_invitation_never_writes_through_a_link_and_hides_when_it_cannot_record() {
    let (d, files) = home();
    let elsewhere = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(d.path().join(".local")).expect("mkdir");
    std::os::unix::fs::symlink(elsewhere.path(), d.path().join(".local/state")).expect("link");
    assert_eq!(shown(&files, false, true, TODAY), None);
    assert!(
        std::fs::read_dir(elsewhere.path())
            .expect("dir")
            .next()
            .is_none()
    );
    assert!(
        invite::set_asking(
            &invite::Files {
                home: None,
                ..files.clone()
            },
            false
        )
        .is_err()
    );
    let no_home = invite::Files {
        home: None,
        ..files
    };
    assert_eq!(shown(&no_home, false, true, TODAY), None);
}
