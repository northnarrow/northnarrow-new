//! Regression guard for the respawn-v2 unit contract
//! (docs/design/WATCHDOG_RESPAWN_V2_DESIGN.md §4): parses the shipped
//! unit files so a well-meaning edit cannot silently re-introduce
//! `BindsTo=` (watchdog stopped on agent crash) or re-enable systemd's
//! start-rate limiter / auto-restart on the agent unit. Also the package
//! hooks that start the units again after a failed package operation
//! (external audit DEP-010), run against stub `systemctl`.

use std::path::PathBuf;

fn unit(name: &str) -> String {
    let p = PathBuf::from(env!("NN_REPO_ROOT"))
        .join("deploy")
        .join("systemd")
        .join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("reading {}: {e}", p.display()))
}

/// Non-comment `Key=Value` lines.
fn directives(body: &str) -> Vec<(String, String)> {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

fn value<'a>(d: &'a [(String, String)], key: &str) -> Option<&'a str> {
    d.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

#[test]
fn watchdog_unit_has_no_bindsto_and_wants_the_agent() {
    let d = directives(&unit("northnarrow-watchdog.service"));
    assert!(
        value(&d, "BindsTo").is_none(),
        "BindsTo= stops the watchdog on an agent CRASH (design §1 #3)"
    );
    assert_eq!(value(&d, "Wants"), Some("northnarrow-agent.service"));
    assert_eq!(value(&d, "After"), Some("northnarrow-agent.service"));
    // Lab PR 216: restarted on every failure (see below).
    assert_eq!(value(&d, "Restart"), Some("always"));
}

#[test]
fn watchdog_execstart_names_the_agent_unit_and_binary() {
    let body = unit("northnarrow-watchdog.service");
    // ExecStart is a multi-line directive (backslash continuations).
    let exec: String = body
        .lines()
        .skip_while(|l| !l.starts_with("ExecStart="))
        .take_while(|l| {
            l.starts_with("ExecStart=") || l.trim_end().ends_with('\\') || l.starts_with("    ")
        })
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        exec.contains("--agent-unit northnarrow-agent.service"),
        "{exec}"
    );
    assert!(
        exec.contains("--agent-bin /usr/local/bin/northnarrow-agent"),
        "{exec}"
    );
}

/// External audit WDG-003: the watchdog verifies the agent's pid by its
/// `/proc/<pid>/exe`, closed to a root process without CAP_SYS_PTRACE
/// (the agent is not dumpable). External audit DEP-014 (NN-AUD-386): and
/// it has nothing else but CAP_BPF — no CAP_SYS_ADMIN, which nothing it
/// does needs.
#[test]
fn watchdog_unit_can_verify_the_agents_executable() {
    let d = directives(&unit("northnarrow-watchdog.service"));
    let caps = value(&d, "CapabilityBoundingSet").expect("bounding set");
    assert!(
        caps.split_whitespace().any(|c| c == "CAP_SYS_PTRACE"),
        "{caps}"
    );
    let mut set: Vec<&str> = caps.split_whitespace().collect();
    set.sort_unstable();
    assert_eq!(set, ["CAP_BPF", "CAP_SYS_PTRACE"], "{caps}");
    assert_eq!(
        d.iter()
            .filter(|(k, _)| k == "CapabilityBoundingSet" || k == "AmbientCapabilities")
            .count(),
        1,
        "one bounding set, no ambient capabilities"
    );
}

/// External audit DEP-017 (NN-AUD-389): journald's default rate limit
/// (10000 lines per 30 s) dropped the rest of an agent burst, chain-head
/// lines included. The agent's unit raises it — bounded, not 0 — and the
/// namespace's config leaves it to the units.
#[test]
fn agent_unit_raises_its_journal_rate_limit() {
    let d = directives(&unit("northnarrow-agent.service"));
    assert_eq!(value(&d, "LogRateLimitIntervalSec"), Some("30s"));
    let burst: u64 = value(&d, "LogRateLimitBurst")
        .expect("LogRateLimitBurst")
        .parse()
        .expect("a number of lines");
    assert!(
        burst > 10_000 && burst <= 100_000,
        "above journald's default, still bounded (0 is no limit): {burst}"
    );
    let w = directives(&unit("northnarrow-watchdog.service"));
    assert!(value(&w, "LogRateLimitBurst").is_none_or(|b| b != "0"));
    let ns = directives(&unit("journald@northnarrow.conf"));
    for key in ["RateLimitBurst", "RateLimitIntervalSec", "Seal"] {
        assert!(
            value(&ns, key).is_none(),
            "{key} belongs to the units / the default"
        );
    }
}

#[test]
fn agent_unit_keeps_restart_no_and_disables_start_rate_limit() {
    let d = directives(&unit("northnarrow-agent.service"));
    assert_eq!(
        value(&d, "Restart"),
        Some("no"),
        "restart policy lives ONLY in the watchdog (design §2.3)"
    );
    assert_eq!(
        value(&d, "StartLimitIntervalSec"),
        Some("0"),
        "systemd's start-rate limiter must not veto the watchdog's backoff"
    );
    assert_eq!(value(&d, "Type"), Some("notify"));
    assert_eq!(
        value(&d, "RuntimeDirectoryPreserve"),
        Some("yes"),
        "/run/northnarrow is shared with the watchdog; a respawn must not wipe it"
    );
    let rw = value(&d, "ReadWritePaths").expect("ReadWritePaths");
    assert!(
        rw.split_whitespace().any(|p| p == "/etc/northnarrow"),
        "/etc/northnarrow must be writable or the audit chain / key bootstrap EROFS (etc-readonly-audit-1): {rw}"
    );
    let caps = value(&d, "CapabilityBoundingSet").expect("bounding set");
    assert!(caps.split_whitespace().any(|c| c == "CAP_KILL"), "{caps}");
}

/// Lot 273d (the lab's round 11 on Debian 13): every drop-in directory of
/// ours the agent's unit makes is writable to the agent — a harmful
/// drop-in made inside a window is moved out of it at the close, which
/// failed with EROFS under `ProtectSystem=strict` — and nothing else of
/// systemd's is.
#[test]
fn the_agent_can_move_a_drop_in_out_of_our_own_directories() {
    let d = directives(&unit("northnarrow-agent.service"));
    let made: Vec<String> = d
        .iter()
        .filter(|(k, v)| k == "ExecStartPre" && v.starts_with("+/bin/mkdir -p "))
        .flat_map(|(_, v)| {
            v.trim_start_matches("+/bin/mkdir -p ")
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(made.len(), 14, "{made:?}");
    let rw: Vec<String> = d
        .iter()
        .filter(|(k, _)| k == "ReadWritePaths")
        .flat_map(|(_, v)| v.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .collect();
    // the review of #497 (N7): the persistent agent one made by the unit
    // too, not by install.sh alone
    assert!(
        made.iter()
            .any(|m| m == "/etc/systemd/system/northnarrow-agent.service.d")
    );
    for dir in made.iter().map(String::as_str) {
        assert!(
            rw.iter().any(|p| p.strip_prefix('-') == Some(dir)),
            "{dir} is not in the agent's ReadWritePaths (`-`: made by a later line): {rw:?}"
        );
    }
    for p in &rw {
        let p = p.trim_start_matches('-');
        assert!(
            [
                "/run/northnarrow",
                "/var/lib/northnarrow",
                "/etc/northnarrow",
                // lot 276: the export worker's JSONL files
                "/var/log/northnarrow/export"
            ]
            .contains(&p)
                || made.iter().any(|m| m == p),
            "{p}: writable to the agent, and not one of its own directories"
        );
    }
}

/// External audit EBPF-001: systemd's stop signals are refused outside a
/// signed trusted-installer window, so a stop must give up quickly and
/// never escalate to a second instance beside the running one.
#[test]
fn both_units_give_up_a_refused_stop_quickly_and_never_double_start() {
    for name in ["northnarrow-agent.service", "northnarrow-watchdog.service"] {
        let d = directives(&unit(name));
        assert_eq!(
            value(&d, "TimeoutStopSec"),
            Some("5s"),
            "{name}: bounded wait on a refused stop"
        );
        assert_eq!(
            value(&d, "SendSIGKILL"),
            Some("no"),
            "{name}: with leftover processes systemd must refuse a new start"
        );
        assert_eq!(
            value(&d, "RefuseManualStop"),
            Some("yes"),
            "{name}: a manual stop must fail loudly, not report a running unit dead"
        );
        // Lot 273b (tamper case C78b): an isolate queues no stop job, which
        // RefuseManualStop= would not refuse and whose refused signals leave
        // the unit recorded dead while its process runs.
        assert_eq!(
            value(&d, "IgnoreOnIsolate"),
            Some("yes"),
            "{name}: an isolate must not stop the unit"
        );
    }
}

/// Lot 273b (the review of #489, R2): the agent's unit makes the four
/// `system.control` directories of both units, empty, before every start,
/// so that the agent registers them (NOCREATE) and a `set-property`
/// drop-in there is refused outside a window.
#[test]
fn the_agent_unit_makes_both_units_set_property_directories() {
    let d = directives(&unit("northnarrow-agent.service"));
    let mkdir = d
        .iter()
        .find(|(k, v)| k == "ExecStartPre" && v.contains("system.control"))
        .map(|(_, v)| v.as_str())
        .expect("an ExecStartPre making the system.control directories");
    assert!(mkdir.starts_with("+/bin/mkdir -p "), "{mkdir}");
    for dir in [
        "/etc/systemd/system.control/northnarrow-agent.service.d",
        "/run/systemd/system.control/northnarrow-agent.service.d",
        "/etc/systemd/system.control/northnarrow-watchdog.service.d",
        "/run/systemd/system.control/northnarrow-watchdog.service.d",
    ] {
        assert!(
            mkdir.split_whitespace().any(|w| w == dir),
            "{dir} in {mkdir}"
        );
    }
}

/// The review of #490 (A): and the watchdog's drop-in directories and the
/// `northnarrow-.service.d` prefix ones (both units read the latter), made
/// empty before every start so that the agent registers them NOCREATE.
#[test]
fn the_agent_unit_makes_the_watchdogs_and_the_prefix_drop_in_directories() {
    let d = directives(&unit("northnarrow-agent.service"));
    let made: Vec<&str> = d
        .iter()
        .filter(|(k, v)| k == "ExecStartPre" && v.starts_with("+/bin/mkdir -p "))
        .flat_map(|(_, v)| v.split_whitespace())
        .collect();
    for dir in [
        "/etc/systemd/system/northnarrow-watchdog.service.d",
        "/run/systemd/system/northnarrow-watchdog.service.d",
        "/etc/systemd/system/northnarrow-.service.d",
        "/run/systemd/system/northnarrow-.service.d",
    ] {
        assert!(made.contains(&dir), "{dir} not made: {made:?}");
    }
}

/// External audit DEP-004: an unmet `Condition*` skips a unit and reports
/// its start job as done — the agent never runs and nothing is failed. An
/// unmet `Assert*` fails the job but leaves the unit inactive (dead), and
/// would pre-empt the check below. The bpffs pre-flight is a command, so
/// without bpffs the unit is `failed` and in `systemctl --failed`.
#[test]
fn agent_unit_asserts_bpffs() {
    for name in ["northnarrow-agent.service", "northnarrow-watchdog.service"] {
        let d = directives(&unit(name));
        let skips: Vec<&str> = d
            .iter()
            .filter(|(k, _)| k.starts_with("Condition"))
            .map(|(k, _)| k.as_str())
            .collect();
        assert!(
            skips.is_empty(),
            "{name}: {skips:?} would skip the unit silently"
        );
    }
    let d = directives(&unit("northnarrow-agent.service"));
    assert!(value(&d, "AssertPathIsMountPoint").is_none());
    assert_eq!(
        value(&d, "ExecStartPre"),
        Some("/usr/bin/mountpoint -q /sys/fs/bpf")
    );
    assert!(
        value(&d, "OnFailure").is_none(),
        "the watchdog restarts the agent; only the watchdog's unit has a failure handler"
    );
}

/// External audit ATP-014 (NN-AUD-262): both units set their search path,
/// without `/usr/local` — systemd's default for a service puts
/// `/usr/local/sbin:/usr/local/bin` first, and a binary planted there ran
/// in place of COMBAT's `iptables-restore`.
#[test]
fn both_units_set_a_path_without_usr_local() {
    for name in ["northnarrow-agent.service", "northnarrow-watchdog.service"] {
        let d = directives(&unit(name));
        let env: Vec<&str> = d
            .iter()
            .filter(|(k, _)| k == "Environment")
            .map(|(_, v)| v.as_str())
            .collect();
        let path = env
            .iter()
            .find_map(|v| v.strip_prefix("PATH="))
            .unwrap_or_else(|| panic!("{name}: no Environment=PATH= ({env:?})"));
        assert_eq!(path, "/usr/sbin:/usr/bin:/sbin:/bin", "{name}");
        assert!(
            path.split(':').all(|dir| !dir.starts_with("/usr/local")),
            "{name}: {path}"
        );
        assert!(
            value(&d, "EnvironmentFile").is_none(),
            "{name}: an EnvironmentFile could set PATH again"
        );
    }
}

/// Lot 374: every unit of ours unsets the loader's and the C library's
/// variables — all of `start_check::LOADER_ENV`, nothing reset or cleared
/// (an empty `UnsetEnvironment=` empties the list) — and sets none of them.
/// Lot 2.8i (the review of #689, F1): and the shell's start-up variables
/// (`start_check::SHELL_ENV`: `BASH_ENV`, `SHELLOPTS`…), which the service
/// manager's environment would hand to the watchdog's boot-time step.
#[test]
fn every_unit_unsets_every_loader_variable() {
    use antitamper_bpf::start_check::{LOADER_ENV, SHELL_ENV};
    for name in [
        "northnarrow-agent.service",
        "northnarrow-watchdog.service",
        "northnarrow-watchdog-failed.service",
    ] {
        let d = directives(&unit(name));
        let lines: Vec<&str> = d
            .iter()
            .filter(|(k, _)| k == "UnsetEnvironment")
            .map(|(_, v)| v.as_str())
            .collect();
        assert!(
            lines.iter().all(|v| !v.is_empty()),
            "{name}: an empty UnsetEnvironment= resets the list"
        );
        let mut unset: Vec<&str> = lines.iter().flat_map(|v| v.split_whitespace()).collect();
        assert!(
            unset.iter().all(|v| !v.contains('=')),
            "{name}: a NAME=value entry unsets only that value: {unset:?}"
        );
        unset.sort_unstable();
        unset.dedup();
        let mut want: Vec<&str> = LOADER_ENV.to_vec();
        want.extend(SHELL_ENV);
        want.sort_unstable();
        assert_eq!(
            unset, want,
            "{name}: UnsetEnvironment= is not LOADER_ENV + SHELL_ENV"
        );
        for (k, v) in &d {
            if k == "Environment" || k == "PassEnvironment" {
                for a in v.split_whitespace() {
                    let var = a.trim_matches('"').split('=').next().unwrap_or("");
                    assert!(
                        !LOADER_ENV.contains(&var) && !SHELL_ENV.contains(&var),
                        "{name}: {k}={a}"
                    );
                }
            }
        }
    }
}

/// The review of #582 (F2 b): every unit of ours that runs one of our
/// binaries denies memory both writable and executable
/// (`MemoryDenyWriteExecute=yes`), set once and never reset: code a start
/// was given, or copied anywhere, is then a file mapping its executable
/// mappings show.
#[test]
fn every_unit_denies_writable_and_executable_memory() {
    for name in [
        "northnarrow-agent.service",
        "northnarrow-watchdog.service",
        "northnarrow-watchdog-failed.service",
    ] {
        let d = directives(&unit(name));
        let set: Vec<&str> = d
            .iter()
            .filter(|(k, _)| k == "MemoryDenyWriteExecute")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(set, ["yes"], "{name}: MemoryDenyWriteExecute= {set:?}");
    }
}

/// The lab round 5 of #582: an OOM kill of one process of either unit (an
/// agent worker, the OOM killer's first pick; the watchdog's `systemctl`
/// child) leaves the unit running. Under systemd's default (`stop`) the
/// unit's stop, refused by the task_kill hook outside a window, left it
/// `failed` with its daemon still running, no main PID and every later
/// start refused (`resources`) — measured on 5.15/systemd 249 and
/// 7.0/systemd 259.
#[test]
fn an_oom_kill_of_one_process_leaves_both_units_running() {
    for name in ["northnarrow-agent.service", "northnarrow-watchdog.service"] {
        let d = directives(&unit(name));
        let set: Vec<&str> = d
            .iter()
            .filter(|(k, _)| k == "OOMPolicy")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(set, ["continue"], "{name}: OOMPolicy= {set:?}");
    }
}

/// A systemd byte size of the units (`768M`, `1G`, `4096`; base 1024), in
/// bytes; `None` for anything else (a percentage, `infinity`).
fn unit_bytes(v: &str) -> Option<u64> {
    let (num, mult) = match v.as_bytes().last()? {
        b'K' => (&v[..v.len() - 1], 1u64 << 10),
        b'M' => (&v[..v.len() - 1], 1 << 20),
        b'G' => (&v[..v.len() - 1], 1 << 30),
        b'T' => (&v[..v.len() - 1], 1 << 40),
        _ => (v, 1),
    };
    num.parse::<u64>().ok()?.checked_mul(mult)
}

/// Every value `key` is set to in `name` (non-comment lines).
fn all_set<'a>(d: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    d.iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .collect()
}

/// Lot 381 (the pre-alpha's Phase 6b, rc11): the units' memory limits are
/// sized from what the lab measured, and this ratchet keeps them so — a
/// new size comes with a new measure, written here. Phase 6b: the agent's
/// cgroup peaked at 316 MiB at a cold start (about 165 MiB of it the
/// kernel's BPF maps) and at most 264 MiB under the storms (2,600 exec/s, a
/// full FIM set, 200 container starts); lot 381's own lab (Debian 13, 4
/// vCPU) saw 344 MiB, the highest yet, after 400 container starts and a
/// 2,500 fork/s storm, with no `memory.high` event. The watchdog's RSS is
/// 5 MiB, its cgroup at most 2.2 MiB. `MemoryMax=1G` is about three times
/// the highest peak (a cap near it fails the maps' load at a start);
/// `MemoryHigh=768M` throttles only above twice every measured load (above
/// it the kernel stalls the agent, which would lose events); the
/// watchdog's `MemoryMax=32M` is six times its RSS. Each is set once,
/// absolute (the self-integrity check compares the cgroup files with them:
/// external audit DEP-005), never below its floor
/// (`antitamper_bpf::cgroup_floors`: a lower value would not be
/// registered). They were 9G / 11G (the LLM advisor's, removed in Wave 4)
/// and 64M — this test fails there.
#[test]
fn the_memory_limits_are_sized_from_the_measured_peaks() {
    use antitamper_bpf::cgroup_floors::{FloorRole, floor_of};
    const MIB: u64 = 1 << 20;
    // the measures (docs/operator/KNOWN_LIMITATIONS.md quotes them): Phase
    // 6b's cold start and storms, lot 381's lab. Lot 2.7's lab, the agent's
    // cgroup sampled each second under the ci and containers corpus on 6.8:
    // p99 221 MiB, below the highest below, and no memory.high or
    // memory.max event
    const AGENT_COLD_START_PEAK: u64 = 316 * MIB;
    const AGENT_STORM_PEAK: u64 = 264 * MIB;
    const AGENT_HIGHEST_PEAK: u64 = 344 * MIB;
    const WATCHDOG_RSS: u64 = 5 * MIB;
    let peaks = [AGENT_COLD_START_PEAK, AGENT_STORM_PEAK, AGENT_HIGHEST_PEAK];
    let highest = peaks.into_iter().max().unwrap();
    let floor = |role, file: &str| -> u64 {
        floor_of(role, file)
            .and_then(|f| f.parse().ok())
            .expect("a byte floor")
    };
    let agent = directives(&unit("northnarrow-agent.service"));
    let wd = directives(&unit("northnarrow-watchdog.service"));
    assert_eq!(
        all_set(&agent, "MemoryMax"),
        ["1G"],
        "the agent's MemoryMax="
    );
    assert_eq!(
        all_set(&agent, "MemoryHigh"),
        ["768M"],
        "the agent's MemoryHigh="
    );
    assert_eq!(
        all_set(&wd, "MemoryMax"),
        ["32M"],
        "the watchdog's MemoryMax="
    );
    assert!(
        all_set(&wd, "MemoryHigh").is_empty(),
        "the watchdog has no MemoryHigh="
    );
    let max = unit_bytes(all_set(&agent, "MemoryMax")[0]).unwrap();
    let high = unit_bytes(all_set(&agent, "MemoryHigh")[0]).unwrap();
    let wd_max = unit_bytes(all_set(&wd, "MemoryMax")[0]).unwrap();
    assert!(
        2 * max >= 5 * highest,
        "MemoryMax at least 2.5× the highest peak"
    );
    assert!(
        max <= 4 * highest,
        "MemoryMax near the measure, not a guess"
    );
    assert!(
        peaks.iter().all(|p| high >= 2 * p),
        "MemoryHigh twice every measured peak"
    );
    assert!(high < max, "MemoryHigh below MemoryMax");
    assert!(
        wd_max >= 6 * WATCHDOG_RSS,
        "the watchdog's cap six times its RSS"
    );
    assert!(max >= floor(FloorRole::Agent, "memory.max"));
    assert!(high >= floor(FloorRole::Agent, "memory.high"));
    assert!(wd_max >= floor(FloorRole::Watchdog, "memory.max"));
    assert_eq!(unit_bytes("1G"), Some(1 << 30));
    assert_eq!(unit_bytes("80%"), None);
}

/// The lab r5 of #582 (fix round 6): the OOM kill count the watchdog reads
/// is the slice's both units run in.
#[test]
fn the_oom_count_read_is_the_units_slice_s() {
    for name in ["northnarrow-agent.service", "northnarrow-watchdog.service"] {
        let d = directives(&unit(name));
        let slice = value(&d, "Slice").expect("Slice=");
        assert_eq!(
            northnarrow_watchdog::witness::UNITS_SLICE_EVENTS,
            format!("/sys/fs/cgroup/{slice}/memory.events"),
            "{name}"
        );
    }
}

/// Lot 374: the watchdog writes its witness chain in the directory the
/// agent makes for it (`nn_proto::witness::WITNESS_DIR`, optional: `-`)
/// and nothing else of the agent's state; under `ProtectSystem=strict`
/// a chain anywhere else would be read-only to it.
#[test]
fn the_watchdog_writes_its_witness_chain_and_nothing_else_of_the_state() {
    let d = directives(&unit("northnarrow-watchdog.service"));
    let rw: Vec<String> = d
        .iter()
        .filter(|(k, _)| k == "ReadWritePaths")
        .flat_map(|(_, v)| v.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .collect();
    assert_eq!(
        rw,
        [
            "/run/northnarrow".to_string(),
            format!("-{}", nn_proto::witness::WITNESS_DIR)
        ]
    );
    assert_eq!(value(&d, "ProtectSystem"), Some("strict"));
}

// ── Lab PR 216 (capability C23): fail-visible supervision ──────────────

const WATCHDOG: &str = "northnarrow-watchdog.service";
const AGENT: &str = "northnarrow-agent.service";
const HANDLER: &str = "northnarrow-watchdog-failed.service";

/// `60s`, `10min`, `5` → seconds.
fn secs(v: &str) -> u64 {
    let v = v.trim();
    let (num, mult) = if let Some(n) = v.strip_suffix("min") {
        (n, 60)
    } else if let Some(n) = v.strip_suffix('s') {
        (n, 1)
    } else {
        (v, 1)
    };
    num.trim()
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("{v}: {e}"))
        * mult
}

/// The `[section]` of a unit, as directives.
fn section_directives(body: &str, section: &str) -> Vec<(String, String)> {
    let mut inside = false;
    let mut kept = String::new();
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            inside = t == format!("[{section}]");
            continue;
        }
        if inside {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    directives(&kept)
}

/// Static review C-44 / G-05: "pidfd wait failed" exited 0 and
/// `Restart=on-failure` never restarted the watchdog. Every failure is now
/// a non-zero status of its own and the unit restarts on all of them — and
/// on a death by any signal — but not on 0, the stop it was told to make.
/// It never stays down (the maintainer's decision): no start limit, a
/// backoff that grows to 60 s and stays there, each failed run recorded by
/// the watchdog (`watchdog_exit`) and the agent (`watchdog_gone`).
/// `OnFailure=` still records what fails the unit itself.
#[test]
fn the_watchdog_restarts_on_every_failure_but_not_after_a_stop() {
    use northnarrow_watchdog::ExitReason;
    let body = unit(WATCHDOG);
    let d = directives(&body);
    assert_eq!(value(&d, "Restart"), Some("always"));
    assert_eq!(
        value(&d, "RestartPreventExitStatus"),
        Some("0"),
        "only a stop the watchdog was told to make is not restarted"
    );
    for r in ExitReason::ALL {
        assert_eq!(
            r.code() == 0,
            r == ExitReason::Stopped,
            "{r:?}: only Stopped may share the prevented status"
        );
    }
    assert!(
        value(&d, "SuccessExitStatus").is_none(),
        "no failure passes as success"
    );
    // lot 2.0: a stop signal it did not request is a failure (restarted),
    // and the restarted watchdog pulls the agent back in, when both were
    // stopped at once
    assert_ne!(ExitReason::UnrequestedSignal.code(), 0);
    assert_eq!(
        value(&section_directives(&body, "Unit"), "Wants"),
        Some("northnarrow-agent.service")
    );
    // backoff between restarts
    let first = secs(value(&d, "RestartSec").expect("RestartSec"));
    let max = secs(value(&d, "RestartMaxDelaySec").expect("RestartMaxDelaySec"));
    let steps: u32 = value(&d, "RestartSteps")
        .expect("RestartSteps")
        .parse()
        .unwrap();
    assert!(
        first >= 1 && max > first && max <= 300 && steps >= 1,
        "{first} {max} {steps}"
    );
    // no start limit: in [Unit] (systemd ignores it in [Service]), 0
    let u = section_directives(&body, "Unit");
    assert_eq!(
        value(&u, "StartLimitIntervalSec"),
        Some("0"),
        "the watchdog never stays down: systemd retries it forever"
    );
    assert!(
        value(&u, "StartLimitBurst").is_none(),
        "no burst without an interval"
    );
    assert_eq!(value(&u, "OnFailure"), Some(HANDLER));
    assert!(
        section_directives(&body, "Service")
            .iter()
            .all(|(k, _)| k != "OnFailure" && !k.starts_with("StartLimit"))
    );
}

/// Static review C-43 / G-06: no core dump from any unit, and each start
/// is bounded. The watchdog's own deadline for a verified agent (30 s,
/// exit 11, recorded) fires before systemd's start timeout; the agent's is
/// explicit and not below systemd's default (the task_kill hook refuses
/// the SIGTERM that follows a start timeout).
#[test]
fn every_unit_forbids_core_dumps_and_bounds_its_start() {
    for name in [AGENT, WATCHDOG, HANDLER] {
        let d = directives(&unit(name));
        assert_eq!(value(&d, "LimitCORE"), Some("0"), "{name}");
        assert!(
            value(&d, "TimeoutStartSec").is_some(),
            "{name}: explicit start timeout"
        );
        assert_ne!(value(&d, "TimeoutStartSec"), Some("infinity"), "{name}");
    }
    let w = directives(&unit(WATCHDOG));
    let w_start = secs(value(&w, "TimeoutStartSec").unwrap());
    assert!(
        w_start > northnarrow_watchdog::PIDFD_OPEN_RETRY_DEADLINE.as_secs(),
        "{w_start} s: the watchdog's own deadline must fire first"
    );
    let a = directives(&unit(AGENT));
    let a_start = secs(value(&a, "TimeoutStartSec").unwrap());
    assert!((90..=600).contains(&a_start), "{a_start}");
}

/// Static review C-43: `/run/northnarrow` is 0700 whichever unit creates
/// it, and kept across restarts (it is shared).
#[test]
fn every_unit_creates_the_run_directory_0700() {
    for name in [AGENT, WATCHDOG, HANDLER] {
        let d = directives(&unit(name));
        assert_eq!(value(&d, "RuntimeDirectory"), Some("northnarrow"), "{name}");
        assert_eq!(value(&d, "RuntimeDirectoryMode"), Some("0700"), "{name}");
        assert_eq!(value(&d, "RuntimeDirectoryPreserve"), Some("yes"), "{name}");
    }
    assert_eq!(
        northnarrow_watchdog::RUN_DIR_MODE,
        0o700,
        "the watchdog creates it with the same mode"
    );
}

/// The `OnFailure=` handler: a oneshot that runs the watchdog's record
/// mode, started only by `OnFailure=` (no `[Install]`), with no capability
/// and nothing writable but `/run/northnarrow`.
#[test]
fn the_failure_handler_only_records() {
    let body = unit(HANDLER);
    let d = directives(&body);
    assert_eq!(value(&d, "Type"), Some("oneshot"));
    let exec = value(&d, "ExecStart").expect("ExecStart");
    assert!(
        exec.starts_with("/usr/local/bin/northnarrow-watchdog --record-unit-failure"),
        "{exec}"
    );
    assert!(
        body.lines().all(|l| l.trim() != "[Install]"),
        "never enabled, only OnFailure= starts it"
    );
    assert_eq!(value(&d, "CapabilityBoundingSet"), Some(""));
    assert_eq!(value(&d, "ReadWritePaths"), Some("/run/northnarrow"));
    assert_eq!(value(&d, "ProtectSystem"), Some("strict"));
    assert_eq!(value(&d, "NoNewPrivileges"), Some("true"));
    assert_eq!(value(&d, "PrivateNetwork"), Some("true"));
    assert_eq!(value(&d, "LogNamespace"), Some("northnarrow"));
    assert!(value(&d, "Restart").is_none() && value(&d, "OnFailure").is_none());
    assert!(
        d.iter()
            .any(|(k, v)| k == "Environment" && v == "PATH=/usr/sbin:/usr/bin:/sbin:/bin"),
        "same search path as the other units"
    );
}

/// The executables a unit names (`ExecStart=`, `ExecStartPre=`, …).
fn executables(body: &str) -> Vec<String> {
    directives(body)
        .into_iter()
        .filter(|(k, _)| k.starts_with("Exec"))
        .filter_map(|(_, v)| {
            v.trim_start_matches(['-', '@', ':', '+', '!'])
                .split_whitespace()
                .next()
                .map(str::to_string)
        })
        .collect()
}

/// `systemd-analyze verify` of the three units, offline: a scratch root
/// holds them under `etc/systemd/system`, a copy of this host's unit
/// directory (the dependencies `LogNamespace=` and the default targets
/// pull in) and stub executables at the paths they name. Any warning fails
/// it, except, on systemd before 254, the two backoff keys it does not
/// know. Skipped where `systemd-analyze` or a unit directory is missing.
#[test]
fn the_units_pass_systemd_analyze_verify() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    let Ok(version) = Command::new("systemd-analyze").arg("--version").output() else {
        eprintln!("skipped: no systemd-analyze on this host");
        return;
    };
    let vendor = ["/usr/lib/systemd/system", "/lib/systemd/system"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.join("sysinit.target").exists());
    let Some(vendor) = vendor else {
        eprintln!("skipped: no systemd unit directory on this host");
        return;
    };
    let major: u32 = String::from_utf8_lossy(&version.stdout)
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let root = tempfile::tempdir().unwrap();
    let units = root.path().join("etc/systemd/system");
    std::fs::create_dir_all(&units).unwrap();
    std::fs::create_dir_all(root.path().join("usr/lib/systemd")).unwrap();
    let cp = Command::new("cp")
        .arg("-a")
        .arg(&vendor)
        .arg(root.path().join("usr/lib/systemd/"))
        .status()
        .expect("cp runs");
    assert!(cp.success(), "copying {}", vendor.display());
    let mut args = Vec::new();
    for name in [AGENT, WATCHDOG, HANDLER] {
        let body = unit(name);
        std::fs::write(units.join(name), &body).unwrap();
        for exe in executables(&body) {
            let stub = root.path().join(exe.trim_start_matches('/'));
            std::fs::create_dir_all(stub.parent().unwrap()).unwrap();
            std::fs::write(&stub, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        args.push(units.join(name));
    }
    let out = Command::new("systemd-analyze")
        .arg("verify")
        .arg("--man=no")
        .arg(format!("--root={}", root.path().display()))
        .args(&args)
        .output()
        .expect("systemd-analyze runs");
    let text =
        String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
    // The host's vendor units are copied as they are: a unit that is an
    // absolute symlink into a tree outside it (dracut's on hosts that build
    // the initramfs with dracut, systemd 259 on the CI runner) dangles under
    // --root. That is the copy, not one of ours.
    let dangling = format!(
        ": Failed to open {}/usr/lib/systemd/system/",
        root.path().display()
    );
    let complaints: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter(|l| {
            !(l.contains(&dangling)
                && l.ends_with("No such file or directory")
                && !l.starts_with("northnarrow"))
        })
        .filter(|l| {
            !(major < 254
                && (l.contains("Unknown key name 'RestartSteps'")
                    || l.contains("Unknown key name 'RestartMaxDelaySec'")))
        })
        .collect();
    assert!(
        out.status.success() && complaints.is_empty(),
        "systemd {major}: {:?}\n{}",
        out.status,
        complaints.join("\n")
    );
}

// ── package hooks: the rollback restart (external audit DEP-010) ──────

fn pkg_hook(name: &str) -> PathBuf {
    PathBuf::from(env!("NN_REPO_ROOT"))
        .join("deploy/release/pkg")
        .join(name)
}

fn restart_block(hook: &str) -> String {
    let p = pkg_hook(hook);
    let body =
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("reading {}: {e}", p.display()));
    let start = body
        .find("# >>> restart_stopped")
        .unwrap_or_else(|| panic!("{hook}: no restart_stopped block"));
    let end = body
        .find("# <<< restart_stopped")
        .unwrap_or_else(|| panic!("{hook}: restart_stopped block not closed"));
    body[start..end].to_string()
}

/// External audit DEP-010 (NN-AUD-382): the post-unpack hook (deb
/// `abort-upgrade`, `abort-remove`, `abort-deconfigure`) and the
/// post-removal hook (`abort-install`, `abort-upgrade`) restart the same
/// way; one copy cannot keep the old `|| true` behind the other's fix.
#[test]
fn package_hooks_share_one_rollback_restart() {
    let a = restart_block("postinst.sh");
    assert_eq!(a, restart_block("postrm.sh"));
    assert!(a.contains("systemctl is-active"), "{a}");
    for hook in ["postinst.sh", "postrm.sh"] {
        let p = pkg_hook(hook);
        let body = std::fs::read_to_string(&p).unwrap();
        assert!(
            body.contains("restart_stopped || exit 1"),
            "{hook}: a failed restart must fail the hook"
        );
    }
}

/// One rollback run of `hook arg` against stub `systemctl`, `logger` and
/// `sleep`: `listed` the restart list, `down` the units whose start fails.
struct Rollback {
    status: Option<i32>,
    stderr: String,
    calls: Vec<String>,
    logged: String,
    list_kept: bool,
}

fn rollback(hook: &str, arg: &str, listed: Option<&[&str]>, down: &[&str]) -> Rollback {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let stub = |name: &str, body: &str| {
        let p = bin.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    stub(
        "systemctl",
        r#"echo "$*" >> "$NN_TEST_DIR/calls"
case "$1" in
    start) [ ! -e "$NN_TEST_DIR/down.$2" ] ;;
    is-active) if [ -e "$NN_TEST_DIR/down.$2" ]; then echo failed; exit 3; fi; echo active ;;
    *) exit 1 ;;
esac"#,
    );
    stub("logger", r#"echo "$*" >> "$NN_TEST_DIR/logged""#);
    stub("sleep", "exit 0");
    for u in down {
        std::fs::write(dir.path().join(format!("down.{u}.service")), "").unwrap();
    }
    let list = dir.path().join("pkg-restart");
    if let Some(units) = listed {
        std::fs::write(
            &list,
            units.iter().map(|u| format!("{u}\n")).collect::<String>(),
        )
        .unwrap();
    }
    let out = std::process::Command::new("sh")
        .arg(pkg_hook(hook))
        .arg(arg)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("NN_TEST_DIR", dir.path())
        .env("PKG_RESTART_FILE", &list)
        .output()
        .expect("sh runs");
    let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap_or_default();
    Rollback {
        status: out.status.code(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        calls: read("calls").lines().map(str::to_string).collect(),
        logged: read("logged"),
        list_kept: list.exists(),
    }
}

const ROLLBACKS: [(&str, &str); 5] = [
    ("postinst.sh", "abort-upgrade"),
    ("postinst.sh", "abort-remove"),
    ("postinst.sh", "abort-deconfigure"),
    ("postrm.sh", "abort-upgrade"),
    ("postrm.sh", "abort-install"),
];
const BOTH: &[&str] = &["northnarrow-agent", "northnarrow-watchdog"];

/// External audit DEP-010 (NN-AUD-382): a unit that does not come back
/// after the rollback fails the hook — the package manager reports the
/// rollback as failed — and is named on stderr and at auth.err. Before,
/// every start was `|| true` and the hook exited 0 with the agent down.
#[test]
fn a_rollback_that_leaves_a_unit_down_fails_and_names_it() {
    for (hook, arg) in ROLLBACKS {
        let r = rollback(hook, arg, Some(BOTH), &["northnarrow-agent"]);
        assert_eq!(r.status, Some(1), "{hook} {arg}: {}", r.stderr);
        assert!(
            r.stderr.contains("northnarrow-agent.service (failed)")
                && r.stderr.contains("without NorthNarrow"),
            "{hook} {arg}: {}",
            r.stderr
        );
        assert!(
            !r.stderr.contains("northnarrow-watchdog.service ("),
            "{hook} {arg}: the watchdog came back: {}",
            r.stderr
        );
        assert!(
            r.logged.starts_with("-p auth.err -t northnarrow-pkg -- ")
                && r.logged.contains("northnarrow-agent.service (failed)"),
            "{hook} {arg}: {:?}",
            r.logged
        );
        assert!(
            r.list_kept,
            "{hook} {arg}: the list stays for the next attempt"
        );
        // the watchdog is still started after a failed agent
        assert_eq!(
            &r.calls[..2],
            [
                "start northnarrow-agent.service",
                "start northnarrow-watchdog.service"
            ],
            "{hook} {arg}"
        );
    }
}

/// The rollback that brings every listed unit back succeeds quietly,
/// agent first, and drops the list; nothing listed starts nothing.
#[test]
fn a_rollback_that_brings_the_units_back_succeeds() {
    for (hook, arg) in ROLLBACKS {
        let r = rollback(hook, arg, Some(BOTH), &[]);
        assert_eq!(r.status, Some(0), "{hook} {arg}: {}", r.stderr);
        assert!(r.stderr.is_empty() && r.logged.is_empty(), "{hook} {arg}");
        assert!(!r.list_kept, "{hook} {arg}");
        assert_eq!(
            r.calls,
            [
                "start northnarrow-agent.service",
                "start northnarrow-watchdog.service",
                "is-active northnarrow-agent.service",
                "is-active northnarrow-watchdog.service",
            ],
            "{hook} {arg}"
        );

        let only = rollback(hook, arg, Some(&["northnarrow-agent"]), &[]);
        assert_eq!(only.status, Some(0), "{hook} {arg}");
        assert_eq!(
            only.calls,
            [
                "start northnarrow-agent.service",
                "is-active northnarrow-agent.service"
            ],
            "{hook} {arg}: only what the pre-unpack hook stopped"
        );

        let none = rollback(hook, arg, None, &["northnarrow-agent"]);
        assert_eq!(none.status, Some(0), "{hook} {arg}");
        assert!(none.calls.is_empty(), "{hook} {arg}: {:?}", none.calls);
    }
}

/// Lot 2.7 (named; R12c-3): the units' slice weighs more than a
/// default slice against an external CPU flood, and not so much that a
/// runaway agent could take the host — at most one half of a host flooded
/// by system.slice and user.slice (100 each), two thirds against one of
/// them — and never below the slices'
/// floor, which a lower value would not be registered at. On main it set
/// no weight (100: a flood of the host's services took its share).
#[test]
fn the_units_slice_weighs_more_than_a_flood_and_never_takes_the_host() {
    use antitamper_bpf::cgroup_floors::{FloorRole, floor_of};
    let d = directives(&unit("northnarrow.slice"));
    let w: u64 = value(&d, "CPUWeight")
        .expect("the slice's CPUWeight=")
        .parse()
        .expect("a number");
    let floor: u64 = floor_of(FloorRole::Slice, "cpu.weight")
        .and_then(|f| f.parse().ok())
        .expect("a weight floor");
    assert!(w > 100 && w >= floor, "more than a default slice: {w}");
    assert!(w <= 200, "at most one half against two default slices: {w}");
    for name in ["northnarrow-agent.service", "northnarrow-watchdog.service"] {
        let u = directives(&unit(name));
        assert_eq!(
            value(&u, "CPUWeight"),
            None,
            "{name}: the slice's weight decides"
        );
    }
}
