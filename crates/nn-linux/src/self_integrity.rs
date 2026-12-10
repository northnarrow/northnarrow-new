//! Self-integrity check (Tappa 10.8, adversarial anti-tamper findings).
//!
//! The kernel hooks stop root from killing, tracing or rewriting the agent;
//! they do not stop root from changing what systemd and the kernel will do
//! to it next. `deploy/lab/adversarial/anti-tamper.sh` found these allowed
//! and silent: a drop-in that overrides `ExecStart=`/`Environment=`,
//! `systemctl set-property` (MemoryMax, TasksMax, CPUQuota — the OOM and
//! starvation route), `oom_score_adj` raised to make the agent the OOM
//! killer's first victim, a bind mount over `/etc/northnarrow` or the
//! binaries, a second bpffs. None of them can be denied without breaking
//! systemd, so the agent proves it instead: every [`BASE_SECS`] (±20 %
//! jitter, so a change cannot be timed between two checks) it compares
//! these against what it saw at boot and against what the install laid
//! down, and every new finding is an ERROR in the journal and a signed
//! audit entry (`integrity_drift`, `kind` + `detail`).
//! Weakening environment variables are reported once at boot. An admin
//! private key left on the host (external audit DEP-001) is reported the
//! same way: it is a credential for whoever is root here.
//!
//! External audit NN-AUD-114: what a round recomputes (drop-ins, shadows,
//! overlays, mounts, admin keys, limits) is a set of active findings, not
//! a "seen once, silent forever" set. A finding that goes away is recorded
//! (`integrity_drift_cleared`, signed); one that comes back is reported
//! again, at most once per [`REREPORT_SECS`] with the number of times it
//! came back in between. Each kind is capped at [`MAX_PER_KIND`] findings
//! per round. External audit NN-AUD-113: the boot round compares the
//! limits with what the units set, and a limit that appears or vanishes
//! after the baseline is drift too.
//!
//! Lab PR 180 (external audit EVD-011, EVD-014): drop-ins are read from
//! the whole unit search path ([`UNIT_SEARCH_PATH`], one list with the
//! unit copies); a round that cannot read the host's mounts reads the
//! agent's own namespace, and one that can read neither says so
//! (`mountinfo_unreadable`); a mount laid after the start over a directory
//! above the agent's paths is reported like one on the paths themselves
//! ([`mount_round`]).
//!
//! Lab PR 184 (external audit DEP-005) raised the agent's `oom_score_adj`
//! to 0 at boot where the unit's memory cap could not bind. Lot 370
//! (F10-4): the agent and the watchdog hold -999 on every host — the host
//! OOM killer's last pick, still killable by their own cgroup's limit
//! (`antitamper_bpf::pin_oom_score_adj`) — and the limits round expects the
//! units' value: the OOM killer's SIGKILL, which no hook refuses, made the
//! agent's role vacant at a moment root could choose.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tracing::{error, info, warn};

use crate::audit::{AuditEntryDraft, AuditLog};
use crate::chain_host_linux::LinuxHost;

pub const BASE_SECS: u64 = 30;
/// The op of the signed integrity findings (the audit chain's since R04a,
/// lab PR 241).
pub const AUDIT_OP: &str = crate::audit::INTEGRITY_DRIFT_OP;

/// Lot 353: the degradation's source when the watchdog recorded a restart
/// loop of stuck recoveries (`agent_restart_loop`).
pub const RESTART_LOOP_DEGRADATION: &str = "agent_restart_loop";

/// Lot 359 (the re-check 3 of #567, P3 e): the watchdog's record of a
/// failed handle on the agent's pinned maps — signed, and a degradation of
/// the agent's status for the rest of its run (a watchdog restarted after
/// the pins were lost stays outside `PROTECTED_PIDS` until a reboot).
pub const PIN_HANDLE_FAILED: &str = "watchdog_pin_handle_failed";

/// Units whose drop-ins, copies and masks are checked. Lab PR 216: the
/// watchdog's `OnFailure=` handler too — masked or overridden, systemd's
/// giving up on the watchdog would leave no record.
pub const UNITS: [&str; 4] = [
    "northnarrow-agent.service",
    "northnarrow-watchdog.service",
    "northnarrow-watchdog-failed.service",
    // Lot 273d: the units' slice
    "northnarrow.slice",
];

/// systemd's system unit load path, highest precedence first
/// (`systemd.unit(5)`, "Unit File Load Path"). A unit file in an earlier
/// directory replaces one with the same name in a later directory — the
/// runtime ones (`/run/systemd/transient`, `system.control`, the
/// generator outputs) outrank even `/etc/systemd/system`. systemd reads a
/// unit's `.d/` drop-ins from every one of them, so this one list is where
/// both the copies ([`unit_shadows`]) and the drop-ins ([`unit_dropins`])
/// are looked for. External audit EVD-011 (NN-AUD-276, lab PR 180): the
/// drop-ins were looked for in eight of these thirteen; a drop-in under
/// `/etc/systemd/system.attached` or `/run/systemd/system.attached` (the
/// portable-service directories) changed the agent's unit unseen. The
/// generator directories are rewritten at every `daemon-reload`, but a
/// drop-in a generator writes there is as effective as any.
// Lot 273d: kept with the host drop-ins' judge, which the watchdog reads
// too.
use antitamper_bpf::host_dropins::UNIT_SEARCH_PATH;

/// Drop-ins `install.sh` lays down itself, with the content it writes.
/// External audit DEP-002: matched on content, not on path alone — the
/// path used to be skipped whatever the file said.
const KNOWN_DROPINS: &[(&str, &str)] = &[
    (
        "/etc/systemd/system/northnarrow-agent.service.d/10-debian-perf-paranoid.conf",
        include_str!(concat!(
            env!("NN_REPO_ROOT"),
            "/deploy/systemd/10-debian-perf-paranoid.conf"
        )),
    ),
    // Lab PR 222: `install.sh --cow-guard` (the guard's fanotify group).
    (
        "/etc/systemd/system/northnarrow-agent.service.d/20-cow-guard.conf",
        include_str!(concat!(
            env!("NN_REPO_ROOT"),
            "/deploy/systemd/20-cow-guard.conf"
        )),
    ),
];

/// Lot 273d: `path` holds exactly what `install.sh` lays down there.
pub fn is_known_dropin(path: &Path, content: &[u8]) -> bool {
    let shown = path.to_string_lossy();
    KNOWN_DROPINS
        .iter()
        .any(|(known, c)| *known == shown && c.as_bytes() == content)
}

/// Environment variables that switch a protection off, into observe mode,
/// or cut the evidence the agent keeps. Each comes with the test its
/// consumer applies (external audit MAIN-008: a narrower test here let a
/// value the consumer honours pass unreported).
pub const WEAKENING_ENV: &[(&str, WeakensWith)] = &[
    ("NN_ANTI_TAMPER_ALLOW_DEGRADED", any_value),
    ("NN_BPF_DEFENSE_OBSERVE", is_one),
    // Only a `dev-unverified` build honours it; a release build does
    // not read it at all, and this entry is what records that someone set
    // it (a signed `weakening_env`): keep it in every build.
    ("NN_ALLOW_UNVERIFIED_BINARY", is_one),
    ("NN_AUDIT_ALLOW_UNWRITABLE", any_value),
    (
        crate::telemetry_probe::INTERVAL_ENV,
        crate::telemetry_probe::interval_weakens,
    ),
    ("NN_DETECT_ONLY", crate::response::config::is_truthy),
    ("NORTHNARROW_DRY_RUN", crate::response::config::is_truthy),
    ("NN_OVERLAY_ALLOW_UNSIGNED", is_one),
    // NN_ADE_ALLOW_MOCK and NN_ADE_ENFORCE (the LLM advisor's mock backend
    // and its licence to act) left with the advisor in Wave 4, lab PR 214:
    // nothing reads them; the agent ignores one, names it in a WARN and
    // signs a High `removed_setting_env` (`removed_setting_env`).
    // External audit MAIN-004: the evidence logs' rotation caps; any
    // override changes how much evidence survives.
    (crate::chainlog::FIM_DRIFT_CAP_ENV, any_value),
    (crate::chainlog::DETECTIONS_CAP_ENV, any_value),
    (crate::chainlog::STATUS_EVENTS_CAP_ENV, any_value),
    (crate::chainlog::ACTIONS_CAP_ENV, any_value),
    // R12c-2 (lab PR 270): beats spaced out beyond the default.
    (
        crate::heartbeat_config::INTERVAL_ENV,
        crate::heartbeat_config::interval_weakens,
    ),
    // External audit PROC-015 (NN-AUD-302): a demo-tappa5 build enforces
    // its demo rules R901..R904 under this variable (in any other build
    // nothing reads it, so it is not reported there).
    (
        crate::decision::engine::ALLOW_DEMO_RULES_ENV,
        crate::decision::engine::allow_demo_rules_weakens,
    ),
    // Lab PR 219: `off` leaves the exploit post-condition guard unattached
    // (`detect` and `enforce` do not weaken).
    (
        crate::sensors::epg::MODE_ENV,
        crate::sensors::epg::turns_off,
    ),
    // Lab PR 224 (CM-14, CM-02 b): a fan-out threshold above its default,
    // a shorter window, a kill tier turned off; an open-flow snapshot
    // interval or age above the default, or no snapshots at all.
    ("NN_NET_SCAN_HOSTS", |v| {
        crate::decision::rules::net_fanout::FanoutConfig::value_weakens("NN_NET_SCAN_HOSTS", v)
    }),
    ("NN_NET_SCAN_PAIRS", |v| {
        crate::decision::rules::net_fanout::FanoutConfig::value_weakens("NN_NET_SCAN_PAIRS", v)
    }),
    ("NN_NET_SCAN_KILL_HOSTS", |v| {
        crate::decision::rules::net_fanout::FanoutConfig::value_weakens("NN_NET_SCAN_KILL_HOSTS", v)
    }),
    ("NN_NET_SCAN_WINDOW_SECS", |v| {
        crate::decision::rules::net_fanout::FanoutConfig::value_weakens(
            "NN_NET_SCAN_WINDOW_SECS",
            v,
        )
    }),
    ("NN_NET_BRUTE_CONNECTS", |v| {
        crate::decision::rules::net_fanout::FanoutConfig::value_weakens("NN_NET_BRUTE_CONNECTS", v)
    }),
    ("NN_NET_BRUTE_KILL_CONNECTS", |v| {
        crate::decision::rules::net_fanout::FanoutConfig::value_weakens(
            "NN_NET_BRUTE_KILL_CONNECTS",
            v,
        )
    }),
    ("NN_NET_BRUTE_WINDOW_SECS", |v| {
        crate::decision::rules::net_fanout::FanoutConfig::value_weakens(
            "NN_NET_BRUTE_WINDOW_SECS",
            v,
        )
    }),
    // Any program exempt from the fan-out rules is a blind spot.
    ("NN_NET_FANOUT_EXEMPT", |v| !v.trim().is_empty()),
    ("NN_NET_SNAPSHOT_INTERVAL_SECS", |v| {
        crate::net::flow_tracker::snapshot_value_weakens(v)
    }),
    ("NN_NET_SNAPSHOT_MIN_AGE_SECS", |v| {
        crate::net::flow_tracker::snapshot_value_weakens(v)
    }),
    ("NN_NET_SNAPSHOT_MAX", |v| {
        v.trim().parse::<u64>().map_or(true, |n| n == 0)
    }),
    // Lot 379 (F8b-1): a test build's injected verifier refusal of a mount
    // guard program (in any other build nothing reads it, so it is not
    // reported there).
    (
        crate::anti_tamper::mount_guard::VERIFIER_REFUSE_ENV,
        crate::anti_tamper::mount_guard::refusal_weakens,
    ),
];

/// Does this value of the variable weaken the agent?
pub type WeakensWith = fn(&str) -> bool;

fn any_value(_: &str) -> bool {
    true
}

fn is_one(value: &str) -> bool {
    value == "1"
}

/// Host paths a mount must not cover (prefix match on the mount point).
const PROTECTED_MOUNT_PREFIXES: &[&str] = &[
    "/etc/northnarrow",
    "/var/lib/northnarrow",
    "/run/northnarrow",
    "/sys/fs/bpf/northnarrow",
    "/etc/systemd/system/northnarrow-",
    // Review 26: the units of a distro package.
    "/usr/lib/systemd/system/northnarrow-",
    // Review 53: hiding the kernel BTF keeps every LSM hook from
    // attaching at the agent's next start.
    "/sys/kernel/btf",
];

/// The canonical bpffs; any other bpf mount is reported.
const BPFFS_ROOT: &str = "/sys/fs/bpf";

/// Operator overlays the agent reads at its next start (`*.local`): an
/// allowlist overlay exempts a comm from detection, a FIM overlay disables
/// a watched path. A new one is refused outside a trusted-installer window
/// since external audit EBPF-015 (the directory is NOCREATE); an existing
/// one stays writable in place, legitimate configuration — so overlays
/// are reported with their hash when they appear or change, and a silent
/// exemption is impossible.
pub const CONFIG_DIR: &str = "/etc/northnarrow";

/// A check that runs this much later than scheduled means the agent did not
/// run in between (cgroup freezer, a stopped VM, starvation).
pub const STALL_SLACK_SECS: u64 = 15;

/// Audit op of a recomputed finding that went away (external audit NN-AUD-114).
pub const CLEARED_OP: &str = crate::audit::INTEGRITY_CLEARED_OP;

/// External audit NN-AUD-114: a finding that clears and comes back is
/// reported again at most once per this many seconds.
pub const REREPORT_SECS: u64 = 600;

/// External audit NN-AUD-114: findings of one kind listed per round; the
/// rest become one "N more" finding.
pub const MAX_PER_KIND: usize = 64;

/// External audit NN-AUD-113: the units as installed, for the limits they
/// set (`KNOWN_DROPINS` embeds the drop-in the same way).
const AGENT_UNIT: &str = include_str!(concat!(
    env!("NN_REPO_ROOT"),
    "/deploy/systemd/northnarrow-agent.service"
));
const WATCHDOG_UNIT: &str = include_str!(concat!(
    env!("NN_REPO_ROOT"),
    "/deploy/systemd/northnarrow-watchdog.service"
));

/// The agent unit's cgroup (cgroup v2 path, as in `/proc/self/cgroup`):
/// its unit under our slice (`common::wire::{OUR_SLICE, AGENT_UNIT}`). The
/// review of #582 (F5): it named `system.slice` since the units moved to
/// `northnarrow.slice` (lot 273d), and NN-AUD-113's limits and the pin
/// lock made again when the unit started without it (#569 F3) never ran;
/// a test ties it to the shipped unit's `Slice=`.
const AGENT_UNIT_CGROUP: &str = "/northnarrow.slice/northnarrow-agent.service";

/// Limit names as [`limits`] reports them.
const LIMIT_CGROUP: &str = "agent cgroup";
const LIMIT_WATCHDOG_OOM: &str = "watchdog oom_score_adj";

/// One finding: `kind` groups, `detail` is what changed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    pub kind: &'static str,
    pub detail: String,
}

/// Jitter `base` by ±20 % (xorshift on the clock; unpredictability, not
/// cryptography).
pub fn jittered(base: Duration) -> Duration {
    let mut x = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15)
        ^ ((std::process::id() as u64) << 17);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    let ms = base.as_millis() as u64;
    let span = ms / 5; // 20 %
    if span == 0 {
        return base;
    }
    Duration::from_millis(ms - span + x % (2 * span + 1))
}

/// `args` as strings, a byte that is not UTF-8 replaced (U+FFFD): the
/// flags [`weakening_flags`] looks for are ASCII.
///
/// Lot 297 (the lab, round r2): the check read `std::env::args()`, which
/// panics on an argument that is not UTF-8 — one the agent's parser
/// accepts (a path) — and the agent (`panic = "abort"`) died at every
/// start; the watchdog's exec respawn keeps such an argument (BUG67).
pub fn lossy_args(args: impl IntoIterator<Item = std::ffi::OsString>) -> Vec<String> {
    args.into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

/// `vars` as strings, as [`lossy_args`] (lot 297: `std::env::vars()`
/// panics on a variable that is not UTF-8); the names
/// [`weakening_env`] looks for are ASCII.
pub fn lossy_vars(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(String, String)> {
    vars.into_iter()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect()
}

/// Environment variables of this process that weaken it.
pub fn weakening_env(vars: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, weakens) in WEAKENING_ENV {
        if let Some((_, v)) = vars.iter().find(|(k, _)| k == name) {
            if weakens(v) {
                out.push(Finding {
                    kind: "weakening_env",
                    detail: format!("{name}={v}"),
                });
            }
        }
    }
    out
}

/// The kind of the signed record of a removed LLM-advisor variable found in
/// the agent's environment (review of #652, P2): the variable is ignored
/// and the agent starts; the record says someone still sets it.
pub const REMOVED_SETTING_ENV_KIND: &str = "removed_setting_env";

/// The variables of the removed LLM advisor (`NN_ADE_*`) in `vars`, by
/// name (never the value), as [`REMOVED_SETTING_ENV_KIND`] findings.
pub fn removed_setting_env(vars: &[(String, String)]) -> Vec<Finding> {
    let mut names: Vec<&str> = vars
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| k.starts_with("NN_ADE_"))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .map(|n| Finding {
            kind: REMOVED_SETTING_ENV_KIND,
            detail: n.to_string(),
        })
        .collect()
}

/// Lot 370 (F10-5): the weakening variables of `own` (this process's
/// environment, [`lossy_vars`]) that came from the service manager's
/// environment — `systemctl set-environment`, no key: `manager` its
/// `show-environment` lines, `NAME=value` — and that the unit does not set
/// (`unit`: its `Environment=` assignments, a protected unit file's or
/// drop-in's, which only a signed window changes). Each is ignored at the
/// start ([`ignore_manager_weakening`]).
pub fn from_the_manager(
    own: &[(String, String)],
    manager: &[String],
    unit: &[String],
) -> Vec<String> {
    weakening_env(own)
        .into_iter()
        .map(|f| f.detail)
        .filter(|assignment| {
            manager.iter().any(|m| m.trim() == assignment)
                && !unit.iter().any(|u| u.trim() == assignment)
        })
        .filter_map(|assignment| assignment.split_once('=').map(|(n, _)| n.to_string()))
        .collect()
}

/// Lot 370 (F10-5): at the agent's start, before anything reads its
/// environment (one thread): every weakening variable that came from the
/// service manager's environment and not from the agent's unit
/// ([`from_the_manager`]) is removed from the process, and the removal is
/// a signed degradation (`weakening_env_ignored`). It was honoured on the
/// next start — after an OOM kill, a watchdog's respawn — with only the
/// `weakening_env` finding. Asked only when such a variable is set (no
/// command otherwise); the manager not asked (no `systemctl`, a timeout):
/// nothing removed, the finding as before. Returns the names removed.
pub fn ignore_manager_weakening(unit_name: &str) -> Vec<String> {
    let own = lossy_vars(std::env::vars_os());
    if weakening_env(&own).is_empty() {
        return Vec::new();
    }
    let run = |args: &[&str]| -> Option<Vec<String>> {
        let bin = crate::trusted_bin::resolve("systemctl").ok()?;
        let mut cmd = bin.command();
        cmd.args(args);
        let out = crate::bounded_cmd::run_bounded(
            cmd,
            None,
            std::time::Duration::from_secs(2),
            "systemctl (the manager's environment)",
        )
        .ok()?;
        out.status.success().then(|| {
            String::from_utf8_lossy(&out.stdout)
                .split(['\n', ' '])
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()
        })
    };
    let (Some(manager), Some(unit)) = (
        run(&["show-environment"]),
        run(&["show", "-p", "Environment", "--value", unit_name]),
    ) else {
        return Vec::new();
    };
    let names = from_the_manager(&own, &manager, &unit);
    for name in &names {
        // SAFETY: the start, before the command line is parsed and before
        // any of the agent's threads: the only others are `run_bounded`'s
        // pipe readers of the two systemctl calls above, which read their
        // pipes and end, and never touch the environment.
        unsafe { std::env::remove_var(name) };
        crate::boot::degradation::report(
            "weakening_env_ignored",
            &format!(
                "{name}: set in the service manager's environment (`systemctl set-environment`, \
                 no key), not by the agent's unit — ignored; a weakening the operator wants \
                 belongs in the unit's Environment= (a signed window)"
            ),
        );
    }
    names
}

/// Lab PR 224: the agent flags that set what a [`WEAKENING_ENV`] variable
/// sets (clap reads either). A weaker value given on the command line —
/// `ExecStart` of a unit, a drop-in, a manual start — is as much a
/// weakening as the variable, and is reported the same way, as
/// `weakening_flag`.
pub const WEAKENING_FLAGS: &[(&str, &str)] = &[
    ("--net-scan-hosts", "NN_NET_SCAN_HOSTS"),
    ("--net-scan-pairs", "NN_NET_SCAN_PAIRS"),
    ("--net-scan-kill-hosts", "NN_NET_SCAN_KILL_HOSTS"),
    ("--net-scan-window-secs", "NN_NET_SCAN_WINDOW_SECS"),
    ("--net-brute-connects", "NN_NET_BRUTE_CONNECTS"),
    ("--net-brute-kill-connects", "NN_NET_BRUTE_KILL_CONNECTS"),
    ("--net-brute-window-secs", "NN_NET_BRUTE_WINDOW_SECS"),
    ("--net-fanout-exempt", "NN_NET_FANOUT_EXEMPT"),
    (
        "--net-snapshot-interval-secs",
        "NN_NET_SNAPSHOT_INTERVAL_SECS",
    ),
    (
        "--net-snapshot-min-age-secs",
        "NN_NET_SNAPSHOT_MIN_AGE_SECS",
    ),
    ("--net-snapshot-max", "NN_NET_SNAPSHOT_MAX"),
];

/// The flags of [`WEAKENING_FLAGS`] in this process's command line (`args`,
/// the program first) whose value weakens it, by the test of the variable
/// they stand for: `--flag value` and `--flag=value`, each occurrence.
pub fn weakening_flags(args: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        for (flag, env) in WEAKENING_FLAGS {
            let value = if arg == *flag {
                i += 1;
                args.get(i).map(String::as_str)
            } else {
                arg.strip_prefix(flag).and_then(|r| r.strip_prefix('='))
            };
            let Some(value) = value else { continue };
            let weakens = WEAKENING_ENV
                .iter()
                .find(|(name, _)| name == env)
                .is_some_and(|(_, w)| w(value));
            if weakens {
                out.push(Finding {
                    kind: "weakening_flag",
                    detail: format!("{flag}={value}"),
                });
            }
            break;
        }
        i += 1;
    }
    out
}

/// [`UNIT_SEARCH_PATH`] under `prefix` (`/` on the host; a temporary
/// root in the tests): the directories a round reads drop-ins and unit
/// copies from.
pub fn unit_roots(prefix: &Path) -> Vec<PathBuf> {
    UNIT_SEARCH_PATH
        .iter()
        .map(|d| prefix.join(d.trim_start_matches('/')))
        .collect()
}

/// Unexpected drop-in files for our units under `roots`.
pub fn unit_dropins(roots: &[&Path]) -> Vec<Finding> {
    unit_dropins_with(roots, KNOWN_DROPINS)
}

/// [`unit_dropins`] with the drop-ins to accept (path, exact content).
fn unit_dropins_with(roots: &[&Path], known_dropins: &[(&str, &str)]) -> Vec<Finding> {
    let mut out = Vec::new();
    // One directory reached twice (merged /usr: /lib/systemd/system is
    // /usr/lib/systemd/system) is read once, under its first spelling.
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for root in roots {
        let mut dirs: Vec<PathBuf> = UNITS.iter().map(|u| root.join(format!("{u}.d"))).collect();
        dirs.push(root.join("northnarrow-.service.d"));
        // the type- and slice-wide ones (lot 273c: slice.d and
        // system.slice.d reach the units' slice): an alert each, their
        // values judged by `crate::host_dropins`
        for (d, _) in crate::host_dropins::TYPE_DIRS {
            dirs.push(root.join(d));
        }
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            if let Ok(canon) = std::fs::canonicalize(&dir) {
                if !seen.insert(canon) {
                    continue;
                }
            }
            for e in entries.flatten() {
                let path = e.path();
                if path.extension().and_then(|x| x.to_str()) != Some("conf") {
                    continue;
                }
                let shown = path.to_string_lossy().to_string();
                // Read as the overlay gate reads (no link, no waiting on a
                // FIFO): anything else is not the known content.
                if known_dropins.iter().any(|(known, content)| {
                    *known == shown
                        && crate::config::overlay_auth::read_overlay::<LinuxHost>(&path)
                            .is_ok_and(|b| b == content.as_bytes())
                }) {
                    continue;
                }
                let stamp = e
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                out.push(Finding {
                    kind: "unit_dropin",
                    detail: format!("{shown} (mtime {stamp})"),
                });
            }
        }
    }
    out
}

/// Review 26: more than one copy of one of our units across the unit
/// search path (`roots`, highest precedence first, [`UNIT_SEARCH_PATH`]
/// in production). A copy in a higher-precedence directory replaces the
/// installed unit at the next `daemon-reload`: `/etc/systemd/system`
/// over a package's `/usr/lib/systemd/system` (nothing existed there to
/// protect at boot), and the tmpfs runtime directories
/// (`/run/systemd/transient`, `system.control`) over either layout;
/// `systemctl mask` is the same shape (a symlink to `/dev/null`). Copies
/// are deduplicated by canonical path, so the merged-`/usr` spellings
/// `/lib/systemd/system` and `/usr/lib/systemd/system` count once.
pub fn unit_shadows(roots: &[&Path]) -> Vec<Finding> {
    let mut out = Vec::new();
    for unit in UNITS {
        let mut copies: Vec<(PathBuf, PathBuf)> = Vec::new();
        for root in roots {
            let path = root.join(unit);
            if antitamper_bpf::kernel_roots::symlink_metadata(&path).is_err() {
                continue;
            }
            let target = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if copies.iter().any(|(_, t)| *t == target) {
                continue;
            }
            copies.push((path, target));
        }
        if copies.len() > 1 {
            let chain: Vec<String> = copies
                .iter()
                .map(|(p, t)| {
                    if p == t {
                        p.display().to_string()
                    } else {
                        format!("{} -> {}", p.display(), t.display())
                    }
                })
                .collect();
            out.push(Finding {
                kind: "unit_shadowed",
                detail: format!("{unit}: {} (the first one wins)", chain.join(" shadows ")),
            });
        }
    }
    out
}

/// A rollback's start gate (`install.sh`) beside the running agent, outside
/// a window: our units would not start again until it goes or the host
/// reboots.
fn rollback_lock_finding(lock: &Path, window_open: bool) -> Option<Finding> {
    if window_open || antitamper_bpf::kernel_roots::symlink_metadata(lock).is_err() {
        return None;
    }
    Some(Finding {
        kind: "upgrade_rollback_lock",
        detail: format!(
            "{}: our units do not start while it is there (an upgrade's rollback holds it): \
             remove it (rmdir), or reboot",
            lock.display()
        ),
    })
}

/// A rollback that stopped on a copy which is not the file it backed up
/// (the transaction's state changed under it) or, in a record of its own,
/// on a file it could not place: signed until the operator, who reads the
/// record, removes it.
fn rollback_refused_finding(record: &Path, what: &str) -> Option<Finding> {
    antitamper_bpf::kernel_roots::symlink_metadata(record).ok()?;
    Some(Finding {
        kind: "upgrade_rollback_refused",
        detail: format!(
            "{}: an upgrade's rollback {what} and stopped: read it, then remove it",
            record.display()
        ),
    })
}

/// Where a round reads the host's mounts: PID 1's mount namespace.
const MOUNTINFO_HOST: &str = "/proc/1/mountinfo";

/// External audit EVD-014 (NN-AUD-277, lab PR 180): read when
/// [`MOUNTINFO_HOST`] cannot be — the agent's own namespace, a copy of
/// the host's at the unit's start that receives the host's later mounts.
const MOUNTINFO_OWN: &str = "/proc/self/mountinfo";

/// External audit EVD-014 (lab PR 180): paths whose mount must not change
/// while the agent runs. A mount over a directory above one of them (a
/// tmpfs over `/var/lib`, a bind over `/etc`, a second bpffs stacked on
/// `/sys/fs/bpf`) hides it as surely as a mount on the path itself, which
/// [`PROTECTED_MOUNT_PREFIXES`] catches: the operator, `nn-admin` and the
/// next start of the agent then see another directory, while the running
/// agent keeps writing to the one it anchored. The agent's own binaries
/// are added at run time.
const MOUNT_WATCHED: &[&str] = &[
    "/etc/northnarrow",
    "/var/lib/northnarrow",
    "/run/northnarrow",
    "/sys/fs/bpf/northnarrow",
    "/sys/kernel/btf",
    "/etc/systemd/system/northnarrow-agent.service",
    "/etc/systemd/system/northnarrow-watchdog.service",
    "/usr/lib/systemd/system/northnarrow-agent.service",
    "/usr/lib/systemd/system/northnarrow-watchdog.service",
    "/etc/systemd/system/northnarrow-watchdog-failed.service",
    "/usr/lib/systemd/system/northnarrow-watchdog-failed.service",
    "/etc/systemd/system/northnarrow.slice",
    "/usr/lib/systemd/system/northnarrow.slice",
];

/// One line of a `mountinfo` text: the shared byte-level parse
/// ([`crate::mountinfo`], lab PR 265, the review of #468 R1/R3 — the split
/// on Unicode spaces shifted the fields of a path holding U+00A0, and a
/// byte that is not UTF-8 anywhere in the table made it unreadable), with
/// the paths as text for the findings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    id: u64,
    parent: u64,
    /// `major:minor` of the filesystem.
    dev: String,
    /// The directory of the filesystem mounted here (`/` for a whole one).
    root: String,
    mount_point: String,
    fstype: String,
    /// The line as parsed, its paths byte for byte (the self-bind rule).
    entry: crate::mountinfo::MountEntry,
}

/// The lines of a `mountinfo` table, in order ([`crate::mountinfo::parse`]);
/// a line not in the kernel's shape is skipped here (and judged by
/// [`malformed_over_protected`]).
fn parse_mountinfo(mountinfo: &[u8]) -> Vec<Mount> {
    crate::mountinfo::parse(mountinfo)
        .entries
        .into_iter()
        .map(|e| Mount {
            id: e.id,
            parent: e.parent,
            dev: e.dev(),
            root: e.root.to_string_lossy().into_owned(),
            mount_point: e.mount_point.to_string_lossy().into_owned(),
            fstype: e.fstype.to_string_lossy().into_owned(),
            entry: e,
        })
        .collect()
}

/// Is `mp` the path or a directory above it?
fn on_path(mp: &str, path: &str) -> bool {
    mp == "/"
        || path == mp
        || path
            .strip_prefix(mp)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The mounts a lookup of `path` crosses, from the namespace's root to the
/// one it ends on. At each step the next mount is a child of the current
/// one on the path, the shallowest (a deeper child of the same parent is
/// under it, out of reach); of children at one mount point, the last
/// listed (mounted on top).
fn mount_chain<'a>(mounts: &'a [Mount], path: &str) -> Vec<&'a Mount> {
    let ids: HashSet<u64> = mounts.iter().map(|m| m.id).collect();
    let Some(mut cur) = mounts
        .iter()
        .rfind(|m| m.mount_point == "/" && !ids.contains(&m.parent))
    else {
        return Vec::new();
    };
    let mut chain = vec![cur];
    while chain.len() <= mounts.len() {
        let next = mounts
            .iter()
            .filter(|m| {
                m.parent == cur.id
                    && m.id != cur.id
                    && m.mount_point.len() >= cur.mount_point.len()
                    && on_path(&m.mount_point, path)
            })
            .fold(None, |best: Option<&Mount>, m| match best {
                Some(b) if b.mount_point.len() < m.mount_point.len() => Some(b),
                _ => Some(m),
            });
        match next {
            Some(n) if !chain.iter().any(|c| c.id == n.id) => {
                chain.push(n);
                cur = n;
            }
            _ => break,
        }
    }
    chain
}

/// A mount the agent's own unit makes in its namespace: `ReadWritePaths=`
/// and `RuntimeDirectory=` bind each directory onto itself — the start's
/// rule ([`crate::mountinfo::is_self_bind`], lab PR 265: the same
/// filesystem as the mount below it, its root that mount's root joined
/// with the path between them, by component; the string suffix it was
/// took any bind whose mount point ends with its root for one: a
/// `/lib/northnarrow` of the root filesystem over `/var/lib/northnarrow`). Only in
/// [`MountSource::Own`]: in the host's namespace there is none.
fn is_unit_sandbox(m: &Mount, mounts: &[Mount], sandbox: &[String]) -> bool {
    sandbox
        .iter()
        .any(|d| std::path::Path::new(d) == m.entry.mount_point)
        && mounts
            .iter()
            .find(|p| p.id == m.parent && p.id != m.id)
            .is_some_and(|p| crate::mountinfo::is_self_bind(&m.entry, &p.entry))
}

/// The directories the agent's unit makes writable (and so binds onto
/// themselves in its own namespace).
fn unit_sandbox_dirs(unit: &str) -> Vec<String> {
    // every ReadWritePaths= line (lot 273d: our drop-in directories on a
    // second one)
    let mut out: Vec<String> = unit_directives(unit, "ReadWritePaths")
        .into_iter()
        .flat_map(str::split_whitespace)
        .map(|d| d.trim_start_matches(['-', '+']).to_string())
        .collect();
    if let Some(rt) = unit_directive(unit, "RuntimeDirectory") {
        out.extend(rt.split_whitespace().map(|d| format!("/run/{d}")));
    }
    out
}

/// Lot 377: [`unit_sandbox_dirs`] of the watchdog's shipped unit — what
/// systemd binds onto itself in the watchdog's namespace, the mount guard's
/// judge of that namespace and [`MountSource::Watchdog`] from one source.
pub(crate) fn watchdog_unit_sandbox_dirs() -> Vec<String> {
    unit_sandbox_dirs(WATCHDOG_UNIT)
}

fn covers_protected(mp: &str, extra_files: &[String]) -> bool {
    PROTECTED_MOUNT_PREFIXES.iter().any(|p| mp.starts_with(p))
        || extra_files.iter().any(|f| mp == f)
}

/// Mounts in a `mountinfo` text that cover a protected path, a bpffs
/// outside the canonical root, or the tracefs the agent reads its
/// tracepoint offsets from.
pub fn mount_findings(mountinfo: impl AsRef<[u8]>, extra_files: &[String]) -> Vec<Finding> {
    let mut out =
        mounts_over_protected(&parse_mountinfo(mountinfo.as_ref()), extra_files, &[], true);
    out.extend(malformed_over_protected(mountinfo.as_ref(), extra_files));
    out
}

/// The re-review of #468 (W1): a line of the table not in the kernel's shape
/// ([`crate::mountinfo::parse`] keeps it aside) whose mount point is a
/// protected path — an nsfs over `agent.sig.key`, whose root is not a path:
/// a `mount_over_protected`, as the start's check refuses it
/// (`boot::continuity::mounts_over`). One elsewhere, or one whose mount
/// point cannot be read (what the start refuses fail-closed, and the kernel
/// never writes), is not a finding of the watcher.
fn malformed_over_protected(mountinfo: &[u8], extra_files: &[String]) -> Vec<Finding> {
    crate::mountinfo::parse(mountinfo)
        .malformed
        .into_iter()
        .filter_map(|bad| {
            let over = bad.mount_point.as_ref()?.to_string_lossy().into_owned();
            if !covers_protected(&over, extra_files) {
                return None;
            }
            Some(Finding {
                kind: "mount_over_protected",
                detail: format!(
                    "{over} (line {} of the mount table, not in the kernel's shape: {})",
                    bad.line, bad.why
                ),
            })
        })
        .collect()
}

/// [`mount_findings`] on parsed lines; a mount of the unit's own sandbox
/// (`sandbox`, the agent's namespace only) is not a finding. `host`: the
/// table is PID 1's.
fn mounts_over_protected(
    mounts: &[Mount],
    extra_files: &[String],
    sandbox: &[String],
    host: bool,
) -> Vec<Finding> {
    mounts_over_protected_in(mounts, mounts, extra_files, sandbox, host)
}

/// [`mounts_over_protected`] on `judged`, a part of the table `mounts`
/// (where a sandbox mount's parent is found).
fn mounts_over_protected_in(
    judged: &[Mount],
    mounts: &[Mount],
    extra_files: &[String],
    sandbox: &[String],
    host: bool,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for m in judged {
        let (mp, root, fstype) = (&m.mount_point, &m.root, m.fstype.as_str());
        if covers_protected(mp, extra_files) {
            if !sandbox.is_empty() && is_unit_sandbox(m, mounts, sandbox) {
                continue;
            }
            // lot 359 (the re-check 3 of #567, N4): the pin directory's lock
            // (its own self-bind on the bpffs) — its loss or change is the
            // lock's own finding (`pin_lock_missing`, `pin_lock_changed`)
            if is_pin_lock(m, mounts) {
                continue;
            }
            out.push(Finding {
                kind: "mount_over_protected",
                detail: format!("{mp} ({fstype}, source root {root})"),
            });
        } else if fstype == "bpf" && mp != BPFFS_ROOT {
            out.push(Finding {
                kind: "bpffs_mount",
                detail: mp.clone(),
            });
        } else if covers_tracefs(mp, root, fstype) {
            out.push(Finding {
                kind: "tracefs_mount",
                detail: format!("{mp} ({fstype}, source root {root})"),
            });
        } else if let Some(f) = over_kernel_view(m, mounts, host) {
            out.push(f);
        }
    }
    out
}

/// Lot 367 (pre-alpha Phase 3-bis, F3b-6): the pin directory's lock in
/// `nn-admin status` — a degradation while the integrity round knows it is
/// not in place (`pin_lock::Keeper::status_line`), withdrawn once a round
/// finds it in place, with the start's own line of a lock it did not find.
/// The High findings of its loss stay in the signed chain either way.
fn show_pin_lock(line: crate::anti_tamper::pin_lock::StatusLine) {
    use crate::anti_tamper::pin_lock::{DEGRADATION_SOURCE, START_DEGRADATION_PREFIX, StatusLine};
    match line {
        StatusLine::NotInPlace(detail) => {
            crate::boot::degradation::report(DEGRADATION_SOURCE, &detail);
        }
        StatusLine::InPlace => {
            crate::boot::degradation::withdraw(DEGRADATION_SOURCE, &[]);
            crate::boot::degradation::retire_where("anti_tamper", |d| {
                d.starts_with(START_DEGRADATION_PREFIX)
            });
        }
        StatusLine::Unwatched => {}
    }
}

/// Lot 359: `m` is the pin directory's lock in the table `mounts`
/// (`anti_tamper::pin_lock::is_lock`).
fn is_pin_lock(m: &Mount, mounts: &[Mount]) -> bool {
    let root = crate::anti_tamper::pin_lock::pin_root();
    if m.entry.mount_point != root {
        return false;
    }
    let entries: Vec<crate::mountinfo::MountEntry> =
        mounts.iter().map(|x| x.entry.clone()).collect();
    crate::anti_tamper::pin_lock::is_lock(&entries, &m.entry, &root)
}

/// The review of #567 (F2): the watchdog the pidfile names, while it is
/// one (its comm, as `prctl` sets it: another process's namespace is not
/// read for it).
fn watchdog_of(pidfile: &Path) -> Option<u32> {
    // lot 357's item 5 (R3-1): the pidfile beneath its anchor, its comm
    // beneath the `/proc` root the start anchored — both bounded
    let text = |b: Vec<u8>| String::from_utf8(b).ok().map(|s| s.trim().to_string());
    let pid = text(crate::anchored::read_bounded(pidfile, 64).ok()?)?
        .parse::<u32>()
        .ok()?;
    let comm = text(
        antitamper_bpf::kernel_roots::read(Path::new(&format!("/proc/{pid}/comm")), 64).ok()?,
    )?;
    (comm == crate::anti_tamper::WATCHDOG_COMM).then_some(pid)
}

/// The directories the agent writes its state, its run files and its
/// configuration in.
const STATE_DIRS: [&str; 3] = [
    "/var/lib/northnarrow",
    "/run/northnarrow",
    "/etc/northnarrow",
];

/// The review of #567 (F3): a state, run or config directory on a
/// read-only file system (its super block or its mount: `statvfs`'s
/// `ST_RDONLY`), in the agent's own view — what the mount guard refuses to
/// make so (a remount) but the kernel may (`errors=remount-ro`), or a
/// window let through: the agent's records, state and audit chain are not
/// written there, signed while they still can be elsewhere (the uplink,
/// the journal).
fn read_only_state() -> Vec<Finding> {
    STATE_DIRS
        .iter()
        .filter_map(|d| {
            let c = std::ffi::CString::new(*d).ok()?;
            let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
            // SAFETY: a NUL-terminated path and a zeroed out-buffer.
            if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
                return None;
            }
            (st.f_flag & libc::ST_RDONLY != 0).then(|| Finding {
                kind: "state_fs_read_only",
                detail: format!(
                    "{d} is on a read-only file system: the agent's writes there (records, \
                     state, the audit chain) fail"
                ),
            })
        })
        .collect()
}

/// Lot 2.6: the degradation's source while a state, run or config
/// directory is on a read-only file system ([`read_only_state`]).
pub const READ_ONLY_DEGRADATION: &str = "state_fs_read_only";

/// Lot 2.6: `findings` kept as the degradations of `source` while they
/// hold — each one's detail a line of `nn-admin status` at once (signed by
/// the registry's flush as soon as the audit log can be written), the
/// lines of those that ended withdrawn. The round's own signed rows are
/// the findings' (`integrity_drift`).
pub fn hold_degradation(source: &str, findings: &[Finding]) {
    let details: Vec<String> = findings.iter().map(|f| f.detail.clone()).collect();
    crate::boot::degradation::withdraw(source, &details);
    for d in &details {
        crate::boot::degradation::report(source, d);
    }
}

/// Lot 353 (pre-alpha Phase 3, X6): the kernel's views the agent reads —
/// each mount point and the file systems that are its own there (a tmpfs
/// at `/sys/fs/cgroup` is a hybrid or legacy cgroup host's).
pub const KERNEL_VIEWS: &[(&str, &[&str])] = &[
    ("/proc", &["proc"]),
    ("/sys", &["sysfs"]),
    ("/sys/fs/cgroup", &["cgroup2", "tmpfs"]),
];

/// Lot 353: a mount over one of the kernel's views ([`KERNEL_VIEWS`]) of
/// another file system than its own, or below `/proc` or `/sys` of a file
/// system not the kernel's (`antitamper_bpf::kernel_roots::KERNEL_MAGICS`:
/// securityfs, tracefs, binfmt_misc, a cgroup v1 controller… are) — a FUSE
/// over `/sys/fs/cgroup` that does not answer, a tmpfs copy over
/// `/proc/sys/kernel`. A `mount_over_protected`, naming the mount, its file
/// system and its source. The agent reads beneath the roots its start
/// anchored and is not held by it; every other reader of the host is.
/// Another mount namespace's mounts (a container's own cgroupfs and
/// `/proc` masks) are not in the table read.
///
/// Lot 353 (the review of #563, F3): at a view's own point, also a mount
/// stacked over another mounted there (a tmpfs over the cgroup2 root — a
/// bind of the same mount onto itself is the same view) and a directory of
/// a file system bound over the point (its source root other than `/`: a
/// cgroup2 subtree over the hierarchy's root, `/proc/sys` over `/proc`);
/// a tmpfs at `/sys/fs/cgroup` is a hybrid or legacy host's only as the
/// bottom mount there. F4: the kernel's own pseudo-file systems at their
/// canonical points, in PID 1's table (`host`), are not mounts over a view
/// ([`canonical_below_view`]).
fn over_kernel_view(m: &Mount, mounts: &[Mount], host: bool) -> Option<Finding> {
    let (mp, fstype) = (m.mount_point.as_str(), m.fstype.as_str());
    let source = m.entry.source.to_string_lossy();
    let named = |what: String| Finding {
        kind: "mount_over_protected",
        detail: format!(
            "{mp} ({fstype}, source {source}, source root {}) {what}",
            m.root
        ),
    };
    let parent = mounts.iter().find(|p| p.id == m.parent && p.id != m.id);
    if let Some((view, own)) = KERNEL_VIEWS.iter().find(|(v, _)| *v == mp) {
        if !own.contains(&fstype) {
            return Some(named(format!(
                "over the kernel's view {view}, which is {}: a reader of the host walks into it",
                own.join(" or ")
            )));
        }
        if m.root != "/" {
            return Some(named(format!(
                "a directory of its file system bound over the kernel's view {view}: a reader \
                 of the host walks into it"
            )));
        }
        return parent
            .filter(|p| p.mount_point == mp && (p.dev != m.dev || p.root != m.root))
            .map(|p| {
                named(format!(
                    "stacked over the {} mounted at the kernel's view {view}: a reader of the \
                     host walks into it",
                    p.fstype
                ))
            });
    }
    let below = ["/proc/", "/sys/"].iter().find(|v| mp.starts_with(*v))?;
    if host && canonical_below_view(m, parent, mounts) {
        return None;
    }
    let kernel = antitamper_bpf::kernel_roots::KERNEL_MAGICS
        .iter()
        .any(|(_, name)| *name == fstype);
    (!kernel).then(|| {
        named(format!(
            "below the kernel's view {}, not one of the kernel's file systems",
            below.trim_end_matches('/')
        ))
    })
}

/// Lot 353 (the review of #563, F3): each kernel view the start refused to
/// anchor (`kernel_roots::unanchored`: a file system not the kernel's at its
/// root, a root that did not answer, a mount over it — a tmpfs over a
/// unified host's cgroup2 root, which a restart used to take for a cgroup
/// v1 host) is a `mount_over_protected` for as long as the run lasts —
/// High, signed, besides its degradation (`kernel_views`).
fn refused_views(why: Vec<String>) -> Vec<Finding> {
    why.into_iter()
        .map(|detail| Finding {
            kind: "mount_over_protected",
            detail,
        })
        .collect()
}

/// The review of #567: the mount guard's drift kinds signed High (beside
/// lot 353's, `Checker::record_detected_since`; the rest are the audit chain's
/// default).
/// Lot 2.8i (the review of #689, F1): bash's start-up variables or the
/// loader's injection set for our units — a drop-in's `Environment=` /
/// `EnvironmentFile=`, PID 1's `DefaultEnvironment=`, the service
/// manager's own environment (`systemctl set-environment`). Our units
/// unset them and run bash with `-p`: an attempt, signed high.
pub const UNIT_ENV_HOSTILE: &str = "unit_env_hostile";

fn high_kind(kind: &str) -> bool {
    matches!(
        kind,
        "own_dropin_weakening"
            | UNIT_ENV_HOSTILE
            | REMOVED_SETTING_ENV_KIND
            | "mount_attrs_changed"
            | "mount_not_canonical"
            | "state_fs_read_only"
            | PIN_VANISHED
            // lot 359 (the re-check 3 of #567, N4)
            | crate::anti_tamper::pin_lock::MISSING
            | crate::anti_tamper::pin_lock::CHANGED
            // lot 374: the other role's vacancy, its successor, a refused start
            | WATCHDOG_START_REFUSED
            | WITNESS_UNAVAILABLE
            // the review of #582 (F2 d)
            | WATCHDOG_RESPAWN_HELD
            | crate::witness::WATCHDOG_SUCCESSOR_FOREIGN
            // the re-check of #582 (N4)
            | crate::witness::WATCHDOG_SUCCESSOR_UNCONFIRMED
            | crate::witness::WITNESS_ROW
            | crate::witness::WITNESS_UNCERTIFIED
            | crate::witness::WITNESS_BROKEN
            | crate::witness::ROLES_VACATED_GAP
            // the review of #597 (P2-1)
            | crate::shutdown_remount::NO_SHUTDOWN_KIND
            // lot 2.2 (the review of #644): a preloaded library in a role
            // process, a foreign cgroup program on the agent's cgroups
            | crate::anti_tamper::role_watch::PRELOAD_KIND
            | crate::anti_tamper::role_watch::CGROUP_FOREIGN_KIND
            // lot 2.0: a role stopped by a signal it did not request
            | UNREQUESTED_STOP
            // lot 2.3b (D5): PID 1's environment changed during a window
            | crate::anti_tamper::trusted_installer::PID1_ENV_CHANGED
            // the fix round of #654: a window expired, its command running
            | crate::anti_tamper::trusted_installer::WINDOW_EXPIRED_RUNNING
            // lot 2.4b (fix round 3 of #662, HGB): the pin root's name taken
            // at an upgrade's handover
            | crate::anti_tamper::handover::HANDOVER_ROOT_TAKEN_KIND
            // fix round 4 of #662 (P2-A): no pin root proven at a handover
            | crate::anti_tamper::handover::HANDOVER_ROOT_UNPROVEN_KIND
            // lot 2.6: the host's signals that blind or stop the agent
            | PATH_MOVED
            | STORAGE_FULL
            | FILE_MAX_LOW
            | NR_OPEN_LOW
            | KERNEL_OLDER
            | "upgrade_rollback_refused"
    )
}

/// Lot 2.0: the agent or the watchdog stopped by a stop signal it did not
/// request — no signed trusted-installer window in force when it came, not
/// the host's shutdown — and started again: the agent's own record of its
/// stop, the watchdog's hold record (`REASON_UNREQUESTED_STOP`). High.
pub const UNREQUESTED_STOP: &str = "unrequested_stop";

/// Lot 374: a start of the watchdog that refused itself (its hold record).
pub const WATCHDOG_START_REFUSED: &str = "watchdog_start_refused";
/// Lot 374: the watchdog's witness not opened (its hold record).
pub const WITNESS_UNAVAILABLE: &str = "witness_unavailable";
/// The review of #582 (F2 d): the watchdog held a start of the agent — the
/// host changed during the vacancy (its hold record, High).
pub const WATCHDOG_RESPAWN_HELD: &str = "watchdog_respawn_held";

/// Fix round 3 of #567: a pin of the agent's gone while it holds the object
/// (`antitamper_bpf::held`) — High.
const PIN_VANISHED: &str = "bpf_pin_vanished";

/// Fix round 3 of #567 (the coordinator's decision): the agent's pins whose
/// object it holds that no longer name it, as findings. A pin removed is
/// pinned again by `repin` (from the descriptor, in the directory it was
/// pinned in: the next start finds it); one replaced or unreadable is told
/// as it is; the pins of a directory gone (the bpffs's last mount, or a
/// mount laid over it) are one finding for the directory. Each object
/// stays attached while the agent runs — its descriptor is held — and not
/// across a restart without its pin.
fn held_pin_findings(
    vanished: Vec<antitamper_bpf::held::Vanished>,
    repin: impl Fn(&antitamper_bpf::held::Vanished) -> anyhow::Result<()>,
) -> Vec<Finding> {
    use antitamper_bpf::held::{Kind, Lost};
    let mut out = Vec::new();
    let mut gone: std::collections::BTreeMap<PathBuf, (usize, usize)> = Default::default();
    for v in vanished {
        if v.lost == Lost::DirectoryGone {
            let n = gone
                .entry(v.path.parent().map(Path::to_path_buf).unwrap_or_default())
                .or_default();
            match v.kind {
                Kind::Link => n.0 += 1,
                Kind::Prog => n.1 += 1,
            }
            continue;
        }
        let after = match repin(&v) {
            Ok(()) => "pinned again from it".to_string(),
            Err(e) => format!("{e:#}"),
        };
        out.push(Finding {
            kind: PIN_VANISHED,
            detail: format!(
                "{}: the agent's {} {}: {}; its descriptor held, attached while the agent runs \
                 (not across a restart without its pin); {after}",
                v.path.display(),
                v.kind.name(),
                v.id,
                v.lost.words()
            ),
        });
    }
    for (dir, (links, progs)) in gone {
        out.push(Finding {
            kind: PIN_VANISHED,
            detail: format!(
                "{}: gone, with the pins of {links} links and {progs} programs of the agent's \
                 (the bpffs unmounted, or a mount over the directory); their descriptors held, \
                 attached while the agent runs, not across a restart: not pinned again, the next \
                 start pins them afresh",
                dir.display()
            ),
        });
    }
    out
}

/// Lot 353 (the review of #563, F4): a kernel pseudo-file system at its
/// canonical mount point below a view, by its type AND its point (and,
/// for the one that is a tmpfs, its parent and source root) — never a path
/// allowed whatever is mounted there: WSL's init lays a tmpfs (source
/// root `/wsl/…`, its lock) over `binfmt_misc`'s `status`, below the
/// binfmt_misc mounted at `/proc/sys/fs/binfmt_misc`, at every boot of a
/// supported platform (`KERNEL_COMPATIBILITY.md`). A tmpfs or a FUSE over
/// `/proc` or `/sys` themselves is at a view's own point, never here.
/// Lot 353 (re-check 1 of #563, N5): that tmpfs only on WSL's kernel
/// ([`on_wsl`]) — any root could name a directory of its own tmpfs `/wsl/…`
/// and bind it there, hiding `status` (and swallowing the `-1` that clears
/// the handlers) on any host.
///
/// Lot 357 (the F4 identity of #563, fixed): by type, point, source and the
/// mount it comes from, in PID 1's table (`host`, the caller's), never by
/// its path alone — WSL's lock is the file `/wsl/binfmt-status-lock` of the
/// host's `/run` (the same device and peer group as PID 1's `/run`
/// tmpfs, source `none`), bound over `status`. A root's own tmpfs, a
/// directory of it named `/wsl/…`, is another device: a finding on WSL
/// too. (The kernel's mount guard leaves binfmt_misc's files alone: no
/// view is below them.)
fn canonical_below_view(m: &Mount, parent: Option<&Mount>, mounts: &[Mount]) -> bool {
    const BINFMT: &str = "/proc/sys/fs/binfmt_misc";
    const WSL_LOCK: &str = "/wsl/binfmt-status-lock";
    match (m.fstype.as_str(), m.mount_point.as_str()) {
        ("binfmt_misc", BINFMT) => true,
        ("tmpfs", p) if p == format!("{BINFMT}/status") => {
            m.root == WSL_LOCK
                && m.entry.source.as_os_str() == "none"
                && parent.is_some_and(|p| p.fstype == "binfmt_misc" && p.mount_point == BINFMT)
                && mounts.iter().any(|r| {
                    r.mount_point == "/run"
                        && r.fstype == "tmpfs"
                        && r.root == "/"
                        && r.dev == m.dev
                })
                && on_wsl()
        }
        _ => false,
    }
}

/// Lot 353 (re-check 1 of #563, N5): whether the running kernel is WSL's —
/// its release (`uname(2)`) names Microsoft (`…-microsoft-standard-WSL2`,
/// WSL1's `…-Microsoft`). The release is the kernel's own: no sysctl sets
/// it, and nothing bound over a file of `/proc` changes what `uname`
/// answers.
fn on_wsl() -> bool {
    if let Some(w) = WSL_FOR_TESTS.with(std::cell::Cell::get) {
        return w;
    }
    static WSL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *WSL.get_or_init(|| {
        // SAFETY: `utsname` is plain old data, valid when zeroed; the
        // kernel fills it.
        let mut u: libc::utsname = unsafe { std::mem::zeroed() };
        // SAFETY: `u` is writable for its size.
        if unsafe { libc::uname(&mut u) } != 0 {
            return false;
        }
        // SAFETY: the kernel NUL-terminates `release` within the array.
        let release = unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) };
        release
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains("microsoft")
    })
}

thread_local! {
    /// A test's answer for [`on_wsl`] on its own thread (only the tests of
    /// this module set it).
    static WSL_FOR_TESTS: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Which namespace a [`MountWatch`] baseline was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountSource {
    /// PID 1's ([`MOUNTINFO_HOST`]).
    Host,
    /// The agent's own ([`MOUNTINFO_OWN`]).
    Own,
    /// The review of #567 (F2): the watchdog's (`/proc/<pid>/mountinfo`).
    Watchdog,
}

impl MountSource {
    /// The words a finding of another namespace than PID 1's starts with.
    fn prefix(self) -> &'static str {
        match self {
            MountSource::Host => "",
            MountSource::Own => "in the agent's own mount namespace: ",
            MountSource::Watchdog => "in the watchdog's mount namespace: ",
        }
    }
}

/// External audit EVD-014 (lab PR 180): how each watched path resolved
/// when the agent started (the first read of a source), to tell a mount
/// laid over it since from the mounts it always crossed (`/`, a separate
/// `/var`, `/run`, `/sys/fs/bpf`).
#[derive(Debug, Default)]
pub struct MountWatch {
    source: Option<MountSource>,
    chains: BTreeMap<String, Vec<Mount>>,
    /// Lot 357: the attributes of the mounts the watched paths resolve
    /// through ([`crate::mount_attrs`]).
    attrs: crate::mount_attrs::AttrWatch,
    /// The brainstorm's 3rd point (the review of #567): the mount guard's
    /// protected points, against which the mounts already there at the
    /// first read are judged (`mount_not_canonical`); `None`: not judged.
    audit_points: Option<Vec<(String, u8)>>,
    /// Lot 389 (F2h-2): this round's `mount_attrs_changed` detail when it
    /// is finalrd's shape in PID 1's table — `/run` lost `noexec` alone
    /// ([`crate::mount_attrs::AttrChange::is_run_made_exec`]) — for the
    /// round to judge against the host's shutdown
    /// ([`crate::shutdown_remount`]).
    run_made_exec: Option<String>,
}

impl MountWatch {
    /// A watch whose first read judges the mounts already there against
    /// the canonical layout of `points` (the mount guard's).
    pub fn auditing(points: Vec<(String, u8)>) -> Self {
        MountWatch {
            audit_points: Some(points),
            ..Default::default()
        }
    }
}

/// One round of the mount check. `primary` is [`MOUNTINFO_HOST`]; when it
/// cannot be read, `fallback` ([`MOUNTINFO_OWN`]) is, and the unit's own
/// bind mounts there are not findings; when neither can, the round's one
/// mount finding is `mountinfo_unreadable` (it used to be skipped without
/// a trace). Mounts over the protected paths are reported as before; a
/// mount laid since the first read over a directory above a watched path
/// ([`MOUNT_WATCHED`], `own_files`) is `mount_over_protected` too, and a
/// mount a watched path resolved through that is gone is
/// `protected_mount_gone`.
pub fn mount_round<T: AsRef<[u8]>>(
    primary: std::io::Result<T>,
    fallback: impl FnOnce() -> std::io::Result<T>,
    own_files: &[String],
    watch: &mut MountWatch,
) -> Vec<Finding> {
    let (text, source) = match primary {
        Ok(t) => (t, MountSource::Host),
        Err(host_err) => match fallback() {
            Ok(t) => (t, MountSource::Own),
            Err(own_err) => {
                return vec![Finding {
                    kind: "mountinfo_unreadable",
                    detail: format!(
                        "{MOUNTINFO_HOST}: {host_err}; {MOUNTINFO_OWN}: {own_err} — mounts over \
                         the agent's directories are not checked"
                    ),
                }];
            }
        },
    };
    mount_round_on(text.as_ref(), source, own_files, watch, None, "")
}

/// The review of #567 (F2): one round of the mount check on a guarded
/// namespace's own table — the agent's (its unit's `ProtectSystem=strict`)
/// or the watchdog's, each its own baseline. A mount `host` shows too (the
/// same mount point, device, root and type: the host's, propagated into
/// the unit's namespace) is the host round's finding, not this one's.
pub fn mount_round_in(
    text: &[u8],
    whose: &str,
    own_files: &[String],
    watch: &mut MountWatch,
    host: &[u8],
) -> Vec<Finding> {
    let source = if whose == "watchdog" {
        MountSource::Watchdog
    } else {
        MountSource::Own
    };
    let host = parse_mountinfo(host);
    mount_round_on(text, source, own_files, watch, Some(&host), source.prefix())
}

fn mount_round_on(
    text: &[u8],
    source: MountSource,
    own_files: &[String],
    watch: &mut MountWatch,
    host: Option<&[Mount]>,
    prefix: &str,
) -> Vec<Finding> {
    let mounts = parse_mountinfo(text);
    let hosts = |m: &Mount| {
        host.is_some_and(|h| {
            h.iter().any(|x| {
                x.mount_point == m.mount_point
                    && x.dev == m.dev
                    && x.root == m.root
                    && x.fstype == m.fstype
            })
        })
    };
    let watched: Vec<String> = MOUNT_WATCHED
        .iter()
        .map(|p| p.to_string())
        .chain(own_files.iter().cloned())
        .collect();
    let first_read = watch.source != Some(source);
    if watch.source != Some(source) {
        if watch.source.is_some() {
            warn!(
                from = ?watch.source,
                to = ?source,
                "integrity: the mount check now reads another namespace — mounts laid before \
                 this round are its new baseline"
            );
        }
        watch.source = Some(source);
        watch.chains.clear();
        watch.attrs = Default::default();
    }
    for p in &watched {
        // A chain not resolved yet (no root mount in an odd read) is taken
        // from the next read that has one, never compared against.
        let base = watch.chains.entry(p.clone()).or_default();
        if base.is_empty() {
            *base = mount_chain(&mounts, p).into_iter().cloned().collect();
        }
    }
    let sandbox = match source {
        MountSource::Host => Vec::new(),
        MountSource::Own => unit_sandbox_dirs(AGENT_UNIT),
        MountSource::Watchdog => unit_sandbox_dirs(WATCHDOG_UNIT),
    };
    let mine: Vec<Mount> = mounts.iter().filter(|m| !hosts(m)).cloned().collect();
    let mut out = mounts_over_protected_in(
        &mine,
        &mounts,
        own_files,
        &sandbox,
        source == MountSource::Host,
    );
    if source != MountSource::Watchdog && host.is_none() {
        out.extend(malformed_over_protected(text, own_files));
    }
    // The brainstorm's 3rd point (the review of #567): at the first read,
    // the mounts already there that are not the canonical ones (an fstab
    // line, a `.mount` unit, the initramfs) — what is over the agent's own
    // paths is a `mount_over_protected` already
    if first_read {
        if let Some(points) = &watch.audit_points {
            let entries: Vec<crate::mountinfo::MountEntry> =
                mine.iter().map(|m| m.entry.clone()).collect();
            for f in crate::anti_tamper::mount_guard::not_canonical(&entries, points) {
                let mp = f.split(" (").next().unwrap_or("");
                if covers_protected(mp, own_files) {
                    continue;
                }
                out.push(Finding {
                    kind: "mount_not_canonical",
                    detail: format!(
                        "{f} — already there when the agent started: made before the mount \
                         guard attached (an fstab line, a .mount unit, the initramfs), it is \
                         taken for the host's own"
                    ),
                });
            }
        }
    }
    // Lot 357 (the coordinator's mount_setattr point): a mount a watched
    // path resolves through made read-only, or its propagation changed —
    // no LSM hook refuses `mount_setattr(2)`; signed High
    let ids: std::collections::BTreeSet<u64> = watched
        .iter()
        .flat_map(|p| mount_chain(&mounts, p).into_iter().map(|m| m.id))
        .collect();
    watch.run_made_exec = None;
    for c in watch.attrs.round_changes(text, &ids) {
        let f = Finding {
            kind: "mount_attrs_changed",
            detail: format!(
                "{}: {} since the agent started — a mount that holds the agent's paths \
                 (read-only: its writes there fail; propagation: what lets a mount made in \
                 another namespace reach the host's view, which the mount guard follows)",
                c.mount_point,
                c.what()
            ),
        };
        // lot 389 (F2h-2): finalrd's shape, in PID 1's table only (its
        // remount changes the host's mount, never a unit's copy)
        if source == MountSource::Host && c.is_run_made_exec() {
            watch.run_made_exec = Some(f.detail.clone());
        }
        out.push(f);
    }
    out.extend(hidden_by_mounts(
        &mounts,
        &watched,
        &watch.chains,
        own_files,
        &hosts,
    ));
    for f in &mut out {
        f.detail = format!("{prefix}{}", f.detail);
    }
    out
}

/// Lot 389 (F2h-2): the same mount — its id, its parent, its place, its
/// file system and source — whatever its attributes: a remount changes
/// those (`mount_attrs_changed`, the attributes' own finding), and rc14 read
/// finalrd's `remount,exec /run` as "/run hides /run/northnarrow: mounted
/// over a directory above them" besides.
fn same_mount(a: &Mount, b: &Mount) -> bool {
    let bare = |m: &Mount| crate::mountinfo::MountEntry {
        options: Default::default(),
        super_options: Default::default(),
        ..m.entry.clone()
    };
    a.id == b.id
        && a.parent == b.parent
        && a.dev == b.dev
        && a.root == b.root
        && a.mount_point == b.mount_point
        && a.fstype == b.fstype
        && bare(a) == bare(b)
}

/// The watched paths whose resolution differs from the baseline, grouped
/// by the mount that differs.
fn hidden_by_mounts(
    mounts: &[Mount],
    watched: &[String],
    base: &BTreeMap<String, Vec<Mount>>,
    own_files: &[String],
    hosts: &dyn Fn(&Mount) -> bool,
) -> Vec<Finding> {
    // (new?, mount id, mount point) -> (mount, paths)
    let mut by_mount: BTreeMap<(bool, u64, String), (Mount, Vec<String>)> = BTreeMap::new();
    for p in watched {
        let Some(before) = base.get(p).filter(|b| !b.is_empty()) else {
            continue;
        };
        let now = mount_chain(mounts, p);
        let same = now
            .iter()
            .zip(before.iter())
            .take_while(|(a, b)| same_mount(a, b))
            .count();
        if same == now.len() && same == before.len() {
            continue;
        }
        let (new, m) = match now.get(same) {
            // Already reported as a mount over the protected path itself.
            Some(m) if covers_protected(&m.mount_point, own_files) => continue,
            // the host's, propagated: the host round's finding
            Some(m) if hosts(m) => continue,
            Some(m) => (true, (*m).clone()),
            None => (false, before[same].clone()),
        };
        by_mount
            .entry((new, m.id, m.mount_point.clone()))
            .or_insert_with(|| (m, Vec::new()))
            .1
            .push(p.clone());
    }
    by_mount
        .into_iter()
        .map(|((new, _, _), (m, paths))| {
            let paths = paths.join(", ");
            if new {
                Finding {
                    kind: "mount_over_protected",
                    detail: format!(
                        "{} ({}, source root {}) hides {paths}: mounted over a directory above \
                         them after the agent started",
                        m.mount_point, m.fstype, m.root
                    ),
                }
            } else {
                Finding {
                    kind: "protected_mount_gone",
                    detail: format!(
                        "{} ({}, source root {}) is no longer mounted: {paths} resolved through it \
                         when the agent started and now resolve through the mount below",
                        m.mount_point, m.fstype, m.root
                    ),
                }
            }
        })
        .collect()
}

/// External audit NN-AUD-098: a mount that changes what the agent reads
/// at a tracefs root (`btf_revalidate::TRACEFS_ROOTS`) — anything but a
/// whole tracefs at the root itself, or anything mounted below it (a file
/// over one `format`, even from tracefs). The offsets the tracepoint
/// sensors read come from there at the next start.
fn covers_tracefs(mp: &str, source_root: &str, fstype: &str) -> bool {
    crate::anti_tamper::btf_revalidate::TRACEFS_ROOTS
        .iter()
        .any(|r| match mp.strip_prefix(r) {
            Some("") => fstype != "tracefs" || source_root != "/",
            Some(rest) => rest.starts_with('/'),
            None => false,
        })
}

/// `*.local` overlays in `dir` with size and a short sha256.
pub fn config_overlays(dir: &Path) -> Vec<Finding> {
    use sha2::{Digest, Sha256};
    let mut out = Vec::new();
    // Lot 357 (re-check 3 of #563, R3-1): the names beneath the directory's
    // anchor (the start's descriptor), never by path — a mount over
    // `/etc/northnarrow` (now refused, the mount guard) no longer holds or
    // blinds the round before it signs; each overlay is opened beneath it
    // too (`LinuxHost::open_read_nofollow`).
    let Ok(names) = crate::anchored::read_dir_names(dir) else {
        return out;
    };
    // External audit ATP-001 / DEP-003: the COMBAT files too, reported as
    // soon as they differ from what the agent was built with — not only
    // when COMBAT engages (a signed change is not drift: see the checker).
    let combat_kind = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .and_then(nn_proto::admin_signed_payload::OverlayKind::from_keyword)
            .filter(|k| crate::config::overlay_auth::shipped_default(*k).is_some())
    };
    let mut paths: Vec<PathBuf> = names
        .into_iter()
        .map(|n| dir.join(n))
        .filter(|p| {
            p.extension().and_then(|x| x.to_str()) == Some("local") || combat_kind(p).is_some()
        })
        .collect();
    paths.sort();
    for path in paths {
        // External audit LLMR-013: read as the overlay gate reads — once, not
        // through a link, never waiting on a FIFO planted at the name (that
        // stopped this check for good); what cannot be read so is reported.
        let bytes = match crate::config::overlay_auth::read_overlay::<LinuxHost>(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                out.push(Finding {
                    kind: "config_overlay",
                    detail: format!("{} (not read: {e})", path.display()),
                });
                continue;
            }
        };
        if let Some(kind) = combat_kind(&path) {
            if crate::config::overlay_auth::shipped_default(kind)
                .is_some_and(|d| d.as_bytes() == bytes.as_slice())
            {
                continue;
            }
        }
        let digest = Sha256::digest(&bytes);
        let short: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
        out.push(Finding {
            kind: "config_overlay",
            detail: format!(
                "{} ({} bytes, sha256 {short}…)",
                path.display(),
                bytes.len()
            ),
        });
    }
    out
}

fn read_trim(path: &Path) -> Option<String> {
    // lot 353: a kernel file beneath the view's root the start anchored
    antitamper_bpf::kernel_roots::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

/// R14c: the process's confinement the unit sets, as [`limits`] names it:
/// `no_new_privs` (`NoNewPrivileges=`), the seccomp mode (2: a filter —
/// `SystemCallFilter=`, `SystemCallArchitectures=`, `LockPersonality=`),
/// the core size limit (`LimitCORE=`, and the agent's own at its start).
const LIMIT_NNP: &str = "agent no_new_privs";
const LIMIT_SECCOMP: &str = "agent seccomp";
const LIMIT_CORE: &str = "agent core limit";

/// `field` of a `/proc/<pid>/status` body.
fn status_field(status: &str, field: &str) -> Option<String> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(field)?.strip_prefix(':'))
        .map(|v| v.trim().to_string())
}

/// The soft core size limit of a `/proc/<pid>/limits` body.
fn core_limit(limits: &str) -> Option<String> {
    limits
        .lines()
        .find_map(|l| l.strip_prefix("Max core file size"))
        .and_then(|rest| rest.split_whitespace().next())
        .map(str::to_string)
}

/// `oom_score_adj` and cgroup limits, as `name → value`.
fn limits(watchdog_pidfile: &Path) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some(x) = read_trim(Path::new("/proc/self/oom_score_adj")) {
        v.push(("agent oom_score_adj".to_string(), x));
    }
    // R14c: the process's (its first thread's: the decision thread's own
    // filter is that thread's)
    if let Ok(status) = crate::state_read::read_state("/proc/self/status") {
        for (name, field) in [(LIMIT_NNP, "NoNewPrivs"), (LIMIT_SECCOMP, "Seccomp")] {
            if let Some(x) = status_field(&status, field) {
                v.push((name.to_string(), x));
            }
        }
    }
    if let Some(x) = antitamper_bpf::kernel_roots::read_to_string("/proc/self/limits")
        .ok()
        .as_deref()
        .and_then(core_limit)
    {
        v.push((LIMIT_CORE.to_string(), x));
    }
    // Lot 357 (re-check 3 of #563, R3-1): the agent's own run directory,
    // beneath its anchor (64 bytes at most), never by path
    let pid = crate::anchored::read_bounded(watchdog_pidfile, 64)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|p| p.trim().parse::<u32>().ok());
    if let Some(pid) = pid {
        if let Some(x) = read_trim(&PathBuf::from(format!("/proc/{pid}/oom_score_adj"))) {
            v.push((LIMIT_WATCHDOG_OOM.to_string(), x));
        }
    }
    if let Some(cg) = own_cgroup() {
        // External audit NN-AUD-113: the path itself, so a move to another
        // cgroup (the root has none of the files below) is drift.
        v.push((LIMIT_CGROUP.to_string(), cg.clone()));
        let base = PathBuf::from("/sys/fs/cgroup").join(cg.trim_start_matches('/'));
        for f in [
            "memory.max",
            "memory.high",
            "pids.max",
            "cpu.max",
            "cgroup.freeze",
        ] {
            if let Some(x) = read_trim(&base.join(f)) {
                v.push((format!("agent {f}"), x));
            }
        }
    }
    v
}

/// The shutdown markers the watchdog refused, one JSON line each
/// ([`nn_proto::shutdown_marker::RejectedRecord`]) at `path`.
pub fn rejected_shutdowns(path: &Path) -> Vec<Finding> {
    // lot 311 (F4): read as bytes — one byte that is not UTF-8 hid every
    // line of the file; a line that does not parse costs itself only
    // lot 357 (re-check 3 of #563, R3-1): beneath the run directory's anchor
    let Ok(body) = crate::anchored::read_state(path) else {
        return Vec::new();
    };
    body.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let detail = match serde_json::from_str::<nn_proto::shutdown_marker::RejectedRecord>(l)
            {
                Ok(r) => format!(
                    "the watchdog refused a shutdown marker at {} (agent pid {}): {} [sha256 {}]",
                    r.at, r.agent_pid, r.reason, r.sha256
                ),
                Err(_) => format!(
                    "the watchdog refused a shutdown marker: {}",
                    l.chars().take(300).collect::<String>()
                ),
            };
            Finding {
                kind: "shutdown_marker_rejected",
                detail,
            }
        })
        .collect()
}

/// External audit DEP-004: the holds the watchdog recorded while the agent
/// was down ([`nn_proto::watchdog_hold::HoldRecord`], one JSON line each) at
/// `path` — a respawn that brought no agent back (a start job queued for a
/// unit that then failed or was skipped) or the restart ceiling. The same
/// file carries the supervision events the watchdog cannot sign, each under
/// its own kind: `admin_socket_vanished` (external audit WDG-007: the
/// agent's admin socket gone after it answered — a frozen agent signs it
/// after its recovery) and `respawn_argv_degraded` (WDG-008: the exec
/// backend respawns with a recorded or the minimal argv).
pub fn watchdog_holds(path: &Path) -> Vec<Finding> {
    // lot 311 (F4): read as bytes, as `rejected_shutdowns`; lot 357: beneath
    // the run directory's anchor
    let Ok(body) = crate::anchored::read_state(path) else {
        return Vec::new();
    };
    body.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            use nn_proto::watchdog_hold as wh;
            let (kind, detail) = match serde_json::from_str::<wh::HoldRecord>(l) {
                Ok(r) => {
                    let (kind, what) = match r.reason.as_str() {
                        wh::REASON_ADMIN_SOCKET_VANISHED => (
                            "admin_socket_vanished",
                            "the watchdog found the agent's admin socket gone",
                        ),
                        wh::REASON_RESPAWN_ARGV_DEGRADED => (
                            "respawn_argv_degraded",
                            "the watchdog could not capture the agent's argv for its respawns",
                        ),
                        // Lab PR 216: the supervisor's own failures.
                        wh::REASON_WATCHDOG_EXIT => (
                            "watchdog_exit",
                            "the watchdog exited on an error (systemd restarts it)",
                        ),
                        wh::REASON_WATCHDOG_FAILED => (
                            "watchdog_failed",
                            "systemd put the watchdog unit in the failed state and stopped \
                             restarting it",
                        ),
                        wh::REASON_STUCK_RECOVERY_FAILED => (
                            "stuck_recovery_failed",
                            "the watchdog could not stop an unresponsive agent; it kept it \
                             protected and supervised",
                        ),
                        wh::REASON_EVENT_LOOP_STALLED => (
                            "event_loop_stalled",
                            "the watchdog found the agent's event loop standing still while its \
                             admin socket answered",
                        ),
                        // Lot 353 (pre-alpha Phase 3, X6): the stuck
                        // recovery named, and the loop it can turn into.
                        wh::REASON_STUCK_UNRESPONSIVE => (
                            "stuck_unresponsive",
                            "the watchdog's stuck recovery stopped an agent that did not answer",
                        ),
                        wh::REASON_AGENT_RESTART_LOOP => (
                            "agent_restart_loop",
                            "the watchdog's stuck recovery restarted the agent again and again",
                        ),
                        wh::REASON_FUSE_ABORTED => (
                            "fuse_aborted",
                            "the watchdog found the agent held in a FUSE request over a path it \
                             depends on and aborted that FUSE connection",
                        ),
                        // Lot 353 (the review of #563, F1): the agent told
                        // the watchdog its signed records failed.
                        wh::REASON_SIGNED_RECORDS_FAILED => (
                            "signed_records_failed",
                            "the watchdog found the agent's signed records failing",
                        ),
                        // Lot 359 (the re-check 3 of #567, P3 e): a
                        // watchdog handle on the pinned maps failed — a
                        // degradation, signed
                        wh::REASON_PIN_HANDLE_FAILED => (
                            PIN_HANDLE_FAILED,
                            "the watchdog's handle on the agent's pinned maps failed",
                        ),
                        // Lot 374: the watchdog's start refused itself
                        // (a loader variable, a mapping not expected), and
                        // its witness not opened — the surviving role signs
                        wh::REASON_START_SELF_CHECK => (
                            WATCHDOG_START_REFUSED,
                            "a start of the watchdog refused itself before it took its role",
                        ),
                        wh::REASON_WITNESS_UNAVAILABLE => (
                            WITNESS_UNAVAILABLE,
                            "the watchdog could not open its witness: the agent's vacancies are \
                             not signed by it",
                        ),
                        wh::REASON_HOLD_RETRY => (
                            "watchdog_hold",
                            "the holding watchdog tried to start the agent again",
                        ),
                        // The review of #582 (F2 d): the host changed during
                        // the vacancy — the start held, or a retry skipped
                        // Lot 2.0: the watchdog stopped by a signal it
                        // did not request (systemd restarts it)
                        wh::REASON_UNREQUESTED_STOP => (
                            UNREQUESTED_STOP,
                            "the watchdog was stopped by a signal it did not request (no signed \
                             window, not the host's shutdown); systemd restarts it",
                        ),
                        wh::REASON_RESPAWN_HELD => (
                            WATCHDOG_RESPAWN_HELD,
                            "the watchdog held instead of starting the agent: the host changed \
                             during the vacancy",
                        ),
                        wh::REASON_HOLD_ENDED => ("watchdog_hold", "the watchdog's hold ended"),
                        // Lot 273c: the agent's fresh cgroup, or the
                        // watchdog's, restored to its floors by the watchdog.
                        wh::REASON_LIMIT_FLOOR_RESTORED => (
                            "limit_floor_restored",
                            "the watchdog restored a resource value below its floor",
                        ),
                        wh::REASON_COPY_BEFORE_RESPAWN => (
                            "systemd_copy_below_floor",
                            "before a respawn the watchdog found systemd's copy of our units below \
                             the floors",
                        ),
                        wh::REASON_LIMIT_FLOOR_NOT_RESTORED => (
                            "limit_floor_not_restored",
                            "the watchdog found a resource value below its floor and could not \
                             restore it",
                        ),
                        _ => ("watchdog_hold", "the watchdog stopped respawning the agent"),
                    };
                    let mut d = format!(
                        "{what} at {} (last agent pid {}): {}: {}",
                        r.at,
                        r.agent_pid,
                        r.reason,
                        r.detail.chars().take(400).collect::<String>()
                    );
                    if let Some(state) = r.unit_state {
                        d.push_str(&format!(
                            " [unit: {}]",
                            state.chars().take(256).collect::<String>()
                        ));
                    }
                    (kind, d)
                }
                Err(_) => (
                    "watchdog_hold",
                    format!(
                        "the watchdog recorded a hold: {}",
                        l.chars().take(300).collect::<String>()
                    ),
                ),
            };
            Finding { kind, detail }
        })
        .collect()
}

/// Lot 353 (the review of #563, point 5): the watchdog's holds at `holds`
/// handed to `sign` (whether every one was signed) and removed only then.
/// The file is renamed to `<holds>.taken` first, so a record the watchdog
/// writes meanwhile goes to a fresh `holds` (read at a later round, never
/// removed unread); a `.taken` left by a round that could not sign is
/// signed first, before the next file is taken.
pub fn take_holds(holds: &Path, sign: impl FnOnce(Vec<Finding>) -> bool) {
    let mut taken = holds.as_os_str().to_os_string();
    taken.push(".taken");
    let taken = PathBuf::from(taken);
    // Lot 357 (re-check 3 of #563, R3-1): each step beneath the run
    // directory's anchor (`*at`), never by path
    let taken_there = match crate::anchored::symlink_metadata(&taken) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    };
    if !taken_there && crate::anchored::rename_noreplace(holds, &taken).is_err() {
        return; // no holds (or the rename refused: read again next round)
    }
    // unreadable: kept (never removed unread)
    let readable = crate::anchored::read_state(&taken).is_ok();
    let found = watchdog_holds(&taken);
    if readable && (found.is_empty() || sign(found)) {
        let _ = crate::anchored::remove_file(&taken);
    }
}

/// Lot 353 (pre-alpha Phase 3, X6): the detail of the stuck marker the
/// watchdog left at `path` before its stuck recovery's SIGINT, when it
/// names this agent (`pid`) and is fresh at `now` (unix seconds) — the
/// SIGINT then stops the agent as `stuck_unresponsive`, never as an
/// operator's `sigint`. The marker is removed (read once); one that names
/// another agent, or is stale, names nothing.
pub fn take_stuck_marker(path: &Path, pid: u32, now: u64) -> Option<String> {
    let text = crate::state_read::read_state(path).ok()?;
    let _ = std::fs::remove_file(path);
    nn_proto::watchdog_hold::stuck_marker_names(&text, pid, now)
}

/// Lab PR 216 (static review TD-10): the watchdog the agent had verified
/// (`prev`) no longer runs — reported as a signed `integrity_drift`
/// (`watchdog_gone`, [`report_event`]) instead of the `info` line that was
/// all the agent left. A crash, a kill or a stop: the watchdog's own record
/// (`watchdog_exit`, or systemd's `watchdog_failed`) says why, when one
/// could be written. `now` is what the agent's refresh finds in its place.
/// Lot 388: signed only through [`watchdog_exit_finding`], which tells the
/// host's or the operator's stop from a death.
fn watchdog_gone(prev: u32, now: &crate::posture::exempt::WatchdogResolution) -> Finding {
    use crate::posture::exempt::WatchdogResolution as R;
    let now = match now {
        R::Verified { pid, .. } => format!("a new watchdog (pid {pid}) is verified"),
        R::NotPresent => "no watchdog runs now (its pidfile is absent)".to_string(),
        R::InvalidPidfile { .. } | R::Unverifiable { .. } | R::ExeMismatch { .. } => {
            "no watchdog is verified now (its pidfile names no running watchdog)".to_string()
        }
    };
    Finding {
        kind: "watchdog_gone",
        detail: format!("the verified watchdog (pid {prev}) no longer runs; {now}"),
    }
}

/// Lot 388 (the triage of #595, a): what the agent knows when one of its
/// own processes ends — the watchdog its round finds gone, a worker its
/// supervisor sees die. At a normal reboot `systemd-shutdown` signals the
/// agent, the watchdog and the workers at the same moment (the only time
/// PID 1 may outside a signed window, EBPF-001): the watchdog's and a
/// worker's ends are quick, the agent's stop takes longer, and what landed
/// in between was signed as a death or a degradation — the watchdog's
/// `watchdog_gone`, held until acknowledged (lot 379, F7-6), and the parse
/// worker's `worker_parse` with a revision of the capability manifest in
/// the stop beat: `nn-admin status` said `DEGRADED` after a normal reboot
/// now and then, the off-host verifier after every one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StopExit {
    /// The process's own stop: the watchdog's pidfile is gone (removed by
    /// its teardown; a kill, an OOM or a crash leaves it naming the dead
    /// pid, and a successor's names the successor); a worker ended by the
    /// stop's `SIGTERM` (a crash, an OOM or a kill ends it otherwise).
    pub clean: bool,
    /// PID 1 is `systemd-shutdown`, the last stage of the host's shutdown
    /// (its comm, which no other process can write).
    pub host_shutdown: bool,
    /// A signed trusted-installer window is open (an upgrade's or an
    /// uninstall's stop).
    pub window_open: bool,
    /// The agent's own stop has begun (its event loop ended).
    pub agent_stopping: bool,
}

/// The watchdog's exit ([`StopExit`]).
pub type WatchdogExit = StopExit;

/// Lot 388: what the agent knows of a stop under way, for [`StopExit`]: a
/// signed trusted-installer window open, its own stop begun — `(window,
/// stopping)`. Handed over by the start once both exist.
pub type StopFacts = std::sync::Arc<dyn Fn() -> (bool, bool) + Send + Sync>;

/// Lot 388: PID 1 is `systemd-shutdown` (its comm, truncated to 15 bytes):
/// the machine is in the last stage of a shutdown. The one reader (the
/// agent's `system_shutdown` stop reason, the watchdog's round, the
/// workers' supervisor).
pub fn pid1_is_systemd_shutdown() -> bool {
    crate::state_read::read_state("/proc/1/comm").is_ok_and(|c| c.trim_end() == "systemd-shutdow")
}

impl StopExit {
    /// An exit `clean` or not, with the host's state now and the agent's
    /// `facts` (`None`: not handed over yet — no window, no stop known).
    pub fn now(clean: bool, facts: Option<&StopFacts>) -> Self {
        let (window_open, agent_stopping) = facts.map_or((false, false), |f| f());
        Self {
            clean,
            host_shutdown: pid1_is_systemd_shutdown(),
            window_open,
            agent_stopping,
        }
    }

    /// Why the watchdog's exit is the host's or the operator's stop, not a
    /// death: a clean stop of its own in the host's shutdown, inside a
    /// signed window, or during the agent's own stop. `None`: a death — a
    /// kill, an OOM or a crash (its pidfile left), or any exit while the host
    /// runs normally, no window open and the agent not stopping. Inside a
    /// window only a clean stop is the operator's, as the watchdog's own
    /// rule for the agent's role (`vacancy_kind`, the re-check of #582, N8).
    pub fn stop_not_death(&self) -> Option<&'static str> {
        if !self.clean {
            return None;
        }
        if self.host_shutdown {
            Some("in the host's shutdown (PID 1 is systemd-shutdown)")
        } else if self.window_open {
            Some("inside a signed trusted-installer window (the operator's stop)")
        } else if self.agent_stopping {
            Some("during the agent's own stop")
        } else {
            None
        }
    }
}

/// Lot 388: whether the watchdog's exit `e` is a death (held until
/// acknowledged, `watchdog_gone`) — every exit but a clean stop in the
/// host's shutdown, a signed window or the agent's own stop.
pub fn watchdog_exit_is_a_death(e: &WatchdogExit) -> bool {
    e.stop_not_death().is_none()
}

/// Lot 388: the finding of the verified watchdog `prev` gone, `now` what
/// the round finds in its place, `e` what it knows of the exit
/// ([`WatchdogExit`], its `clean` from `now`): a death (`watchdog_gone`,
/// held until acknowledged) or, for the host's or the operator's stop, a
/// note (`witness::WATCHDOG_STOPPED`, never held) — signed either way
/// ([`report_or_note`]).
pub fn watchdog_exit_finding(
    prev: u32,
    now: &crate::posture::exempt::WatchdogResolution,
    mut e: WatchdogExit,
) -> Finding {
    e.clean = matches!(now, crate::posture::exempt::WatchdogResolution::NotPresent);
    match e.stop_not_death() {
        None => watchdog_gone(prev, now),
        Some(why) => Finding {
            kind: crate::witness::WATCHDOG_STOPPED,
            detail: format!(
                "the verified watchdog (pid {prev}) stopped {why}: its own stop removed its \
                 pidfile; no watchdog runs now"
            ),
        },
    }
}

/// The last `key=value` of a unit's `[Service]` section, comments skipped.
/// Every value of `key` in `unit`'s `[Service]`, in order (a list
/// directive that accumulates, `ReadWritePaths=`).
fn unit_directives<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
    let mut in_service = false;
    let mut out = Vec::new();
    for line in unit.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_service = line == "[Service]";
            continue;
        }
        if !in_service || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                out.push(v.trim());
            }
        }
    }
    out
}

fn unit_directive<'a>(unit: &'a str, key: &str) -> Option<&'a str> {
    let mut in_service = false;
    let mut found = None;
    for line in unit.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_service = line == "[Service]";
            continue;
        }
        if !in_service || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                found = Some(v.trim());
            }
        }
    }
    found
}

/// A systemd byte size (`9G`, `512M`, `4096`; base 1024) as the cgroup
/// file shows it. `infinity` is `max`.
fn systemd_bytes(v: &str) -> Option<String> {
    if v == "infinity" {
        return Some("max".to_string());
    }
    let (num, mult) = match v.chars().last()? {
        'K' => (&v[..v.len() - 1], 1u64 << 10),
        'M' => (&v[..v.len() - 1], 1 << 20),
        'G' => (&v[..v.len() - 1], 1 << 30),
        'T' => (&v[..v.len() - 1], 1 << 40),
        c if c.is_ascii_digit() => (v, 1),
        _ => return None,
    };
    num.parse::<u64>()
        .ok()?
        .checked_mul(mult)
        .map(|b| b.to_string())
}

/// The agent's own cgroup (cgroup v2 path, as in `/proc/self/cgroup`).
fn own_cgroup() -> Option<String> {
    crate::state_read::read_state("/proc/self/cgroup")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("0::").map(str::to_string))
}

/// One limit the units set, as [`limits`] names it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpectedLimit {
    name: String,
    value: String,
    /// Absent at boot is itself a finding. `false`: compared only when
    /// the file exists at boot (`cpu.max` needs the cpu controller).
    required: bool,
}

/// External audit NN-AUD-113: the limits the shipped units set. A
/// directive the parser does not understand is left out (never a guess);
/// a test keeps every one the units set understood. Lot 370 (F10-4): the
/// agent's `oom_score_adj` is the unit's on every host (DEP-005's raise to
/// 0 where the memory cap cannot bind is gone).
fn expected_limits() -> Vec<ExpectedLimit> {
    let mut out = Vec::new();
    let mut push = |name: &str, value: Option<String>, required: bool| {
        if let Some(value) = value {
            out.push(ExpectedLimit {
                name: name.to_string(),
                value,
                required,
            });
        }
    };
    push(LIMIT_CGROUP, Some(AGENT_UNIT_CGROUP.to_string()), true);
    push(
        "agent oom_score_adj",
        unit_directive(AGENT_UNIT, "OOMScoreAdjust")
            .and_then(|v| v.parse::<i32>().ok())
            .map(|v| v.to_string()),
        true,
    );
    push(
        "agent memory.high",
        unit_directive(AGENT_UNIT, "MemoryHigh").and_then(systemd_bytes),
        true,
    );
    push(
        "agent memory.max",
        unit_directive(AGENT_UNIT, "MemoryMax").and_then(systemd_bytes),
        true,
    );
    push(
        "agent pids.max",
        unit_directive(AGENT_UNIT, "TasksMax")
            .filter(|v| v.chars().all(|c| c.is_ascii_digit()))
            .map(str::to_string),
        true,
    );
    // No CPUQuota= in the agent's unit: no quota, the kernel's default
    // period.
    if unit_directive(AGENT_UNIT, "CPUQuota").is_none() {
        push("agent cpu.max", Some("max 100000".to_string()), false);
    }
    // R14c: the unit's confinement of the process
    push(
        LIMIT_NNP,
        matches!(
            unit_directive(AGENT_UNIT, "NoNewPrivileges"),
            Some("true" | "yes")
        )
        .then(|| "1".to_string()),
        true,
    );
    push(
        LIMIT_SECCOMP,
        [
            "SystemCallFilter",
            "SystemCallArchitectures",
            "LockPersonality",
        ]
        .iter()
        .any(|k| unit_directive(AGENT_UNIT, k).is_some())
        .then(|| "2".to_string()),
        true,
    );
    push(
        LIMIT_CORE,
        unit_directive(AGENT_UNIT, "LimitCORE")
            .filter(|v| *v == "0")
            .map(str::to_string),
        true,
    );
    // The watchdog registers later: compared when it first can be read.
    push(
        LIMIT_WATCHDOG_OOM,
        unit_directive(WATCHDOG_UNIT, "OOMScoreAdjust").map(str::to_string),
        false,
    );
    out
}

/// External audit NN-AUD-113: `oom_score_adj` and cgroup limits against a
/// baseline. With the unit's expectations (the agent runs in its unit's
/// cgroup), the baseline holds what the units set, so a value changed
/// before the first round is drift too (`limit_unexpected`). Otherwise it
/// is what the first round saw. A limit that appears or vanishes after
/// the baseline is drift (`limit_appeared` / `limit_removed`), except the
/// watchdog's `oom_score_adj`: its process comes and goes with the
/// watchdog, so its absence is not drift and its first value is compared
/// with the unit's (or adopted, without the unit's expectations).
#[derive(Default)]
struct LimitWatch {
    baseline: BTreeMap<String, String>,
    from_unit: BTreeSet<String>,
    /// Limits the unit does not require (`cpu.max`): the controller comes
    /// and goes with systemd's delegation (a daemon-reload, a sibling's
    /// accounting) — its absence is not drift, a different value is.
    optional: BTreeSet<String>,
    armed: bool,
}

impl LimitWatch {
    /// The limit findings for `now`. The first call takes the baseline.
    fn observe(&mut self, now: &[(String, String)], expected: &[ExpectedLimit]) -> Vec<Finding> {
        let now: BTreeMap<String, String> = now.iter().cloned().collect();
        if !self.armed {
            self.armed = true;
            self.baseline = now.clone();
            for e in expected {
                if !e.required && e.name != LIMIT_WATCHDOG_OOM {
                    self.optional.insert(e.name.clone());
                }
                if e.required || e.name == LIMIT_WATCHDOG_OOM || now.contains_key(&e.name) {
                    self.baseline.insert(e.name.clone(), e.value.clone());
                    self.from_unit.insert(e.name.clone());
                }
            }
        }
        let names: BTreeSet<String> = self.baseline.keys().chain(now.keys()).cloned().collect();
        let mut out = Vec::new();
        for name in names {
            let before = self.baseline.get(&name).cloned();
            let after = now.get(&name).cloned();
            if before == after {
                continue;
            }
            if after.is_none() && self.optional.contains(&name) {
                continue;
            }
            if name == LIMIT_WATCHDOG_OOM {
                let Some(after) = &after else { continue };
                if before.is_none() {
                    self.baseline.insert(name, after.clone());
                    continue;
                }
            }
            let shown = |v: &Option<String>| v.clone().unwrap_or_else(|| "absent".to_string());
            let finding = if self.from_unit.contains(&name) {
                Finding {
                    kind: "limit_unexpected",
                    detail: format!(
                        "{name}: expected {} (unit), found {}",
                        shown(&before),
                        shown(&after)
                    ),
                }
            } else {
                let kind = match (&before, &after) {
                    (None, _) => "limit_appeared",
                    (_, None) => "limit_removed",
                    _ => "limit_changed",
                };
                Finding {
                    kind,
                    detail: format!("{name}: {} → {}", shown(&before), shown(&after)),
                }
            };
            out.push(finding);
        }
        out
    }
}

/// What one round records for a recomputed finding.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Emit {
    /// Present and reported; `reappeared`: times it came back since the
    /// previous report, while the re-report was held back. Lot 2.6:
    /// `since`, the unix second it was first found when its signed row is
    /// late (an earlier round could not sign it).
    Detected {
        f: Finding,
        reappeared: u32,
        since: Option<u64>,
    },
    /// Gone. `reappeared` as above, when the comebacks were never reported.
    Cleared { f: Finding, reappeared: u32 },
    /// Lot 2.6: gone before any round could sign it (the audit log not
    /// writable while it held: a read-only or full file system) — signed
    /// now, found at unix second `since`, and ended.
    Ended {
        f: Finding,
        reappeared: u32,
        since: u64,
    },
}

#[derive(Debug, Clone, Copy)]
struct History {
    last_report: Option<u64>,
    /// Comebacks since `last_report`, not reported yet.
    suppressed: u32,
    /// The present occurrence has been reported (so its end is recorded).
    reported: bool,
}

/// External audit NN-AUD-114: the findings a round recomputes, as a set
/// diffed from round to round, instead of a set of everything ever seen.
#[derive(Default)]
struct ActiveSet {
    active: HashSet<Finding>,
    history: HashMap<Finding, History>,
    /// Lot 2.6: present, and its signed row not written (the unix second it
    /// was first found): reported again at every round until it is.
    unsigned: HashMap<Finding, u64>,
    /// Lot 2.6: those that ended before their row was written: signed at
    /// the next round that can (at most [`MAX_ONCE`] wait).
    ended_unsigned: Vec<(Finding, u32, u64)>,
}

impl ActiveSet {
    /// Diff `current` (already capped, [`cap_per_kind`]) against the
    /// previous round, at unix second `now`.
    fn update(&mut self, current: HashSet<Finding>, now: u64) -> Vec<Emit> {
        let mut out: Vec<Emit> = std::mem::take(&mut self.ended_unsigned)
            .into_iter()
            .map(|(f, reappeared, since)| Emit::Ended {
                f,
                reappeared,
                since,
            })
            .collect();
        let mut gone: Vec<&Finding> = self.active.difference(&current).collect();
        gone.sort_by(|a, b| (a.kind, &a.detail).cmp(&(b.kind, &b.detail)));
        for f in gone {
            // lot 2.6: it ended before its row could be written — signed
            // now, found then, and ended
            if let Some(since) = self.unsigned.remove(f) {
                let reappeared = self.history.get(f).map_or(0, |h| h.suppressed);
                self.history.remove(f);
                out.push(Emit::Ended {
                    f: f.clone(),
                    reappeared,
                    since,
                });
                continue;
            }
            if let Some(h) = self.history.get_mut(f) {
                if h.reported {
                    h.reported = false;
                    out.push(Emit::Cleared {
                        f: f.clone(),
                        reappeared: 0,
                    });
                }
            }
        }
        let mut present: Vec<&Finding> = current.iter().collect();
        present.sort_by(|a, b| (a.kind, &a.detail).cmp(&(b.kind, &b.detail)));
        for f in present {
            let h = self.history.entry(f.clone()).or_insert(History {
                last_report: None,
                suppressed: 0,
                reported: false,
            });
            if h.reported {
                continue;
            }
            let due = never_held_back(f.kind)
                || h.last_report
                    .is_none_or(|t| now.saturating_sub(t) >= REREPORT_SECS);
            if !due {
                // came back inside the back-off window: counted, held back
                if !self.active.contains(f) {
                    h.suppressed = h.suppressed.saturating_add(1);
                }
            } else {
                out.push(Emit::Detected {
                    f: f.clone(),
                    reappeared: h.suppressed,
                    since: self.unsigned.get(f).copied(),
                });
                h.last_report = Some(now);
                h.suppressed = 0;
                h.reported = true;
            }
        }
        // Forget what is gone and out of its back-off window; comebacks
        // that were held back and never reported are recorded first.
        let mut expired: Vec<(Finding, u32)> = Vec::new();
        self.history.retain(|f, h| {
            let keep = current.contains(f)
                || h.last_report
                    .is_some_and(|t| now.saturating_sub(t) < REREPORT_SECS);
            if !keep && h.suppressed > 0 {
                expired.push((f.clone(), h.suppressed));
            }
            keep
        });
        expired.sort_by(|a, b| (a.0.kind, &a.0.detail).cmp(&(b.0.kind, &b.0.detail)));
        out.extend(
            expired
                .into_iter()
                .map(|(f, reappeared)| Emit::Cleared { f, reappeared }),
        );
        self.active = current;
        out
    }

    /// Lot 2.6: the row of `f` (present, emitted at unix second `now`) was
    /// not written — it is emitted again at the next round, with when it
    /// was first found.
    fn not_signed(&mut self, f: &Finding, reappeared: u32, now: u64) {
        if let Some(h) = self.history.get_mut(f) {
            h.reported = false;
            h.last_report = None;
            h.suppressed = reappeared;
        }
        if self.unsigned.len() < MAX_ONCE || self.unsigned.contains_key(f) {
            self.unsigned.entry(f.clone()).or_insert(now);
        }
    }

    /// Lot 2.6: the row was written — nothing waits for it any more.
    fn signed(&mut self, f: &Finding) {
        self.unsigned.remove(f);
    }

    /// Lot 2.6: the late row of an ended finding was not written either —
    /// it waits for the next round.
    fn ended_not_signed(&mut self, f: Finding, reappeared: u32, since: u64) {
        if self.ended_unsigned.len() < MAX_ONCE {
            self.ended_unsigned.push((f, reappeared, since));
        }
    }
}

/// The review of #668 (P2-1): the kinds whose comeback is signed at once,
/// never held back by the back-off ([`REREPORT_SECS`]): a degradation held
/// while found (`nn-admin status`, the trust level) is read from the signed
/// rows, and a refill of the state's file system held back for up to ten
/// minutes was a full file system the status called fine. Its own
/// hysteresis bounds the rows: it clears only with room beyond the reserve
/// it released ([`storage_round_with`]). The mini-hunt: the lot's other
/// degradations held while found, the same way (a limit lowered again, a
/// directory moved again, inside ten minutes); only root moves them.
fn never_held_back(kind: &str) -> bool {
    matches!(kind, STORAGE_FULL | FILE_MAX_LOW | NR_OPEN_LOW | PATH_MOVED)
}

/// External audit NN-AUD-114: at most [`MAX_PER_KIND`] findings of each
/// kind (the first by detail, so the same ones are listed every round),
/// then one finding that counts the rest.
fn cap_per_kind(findings: Vec<Finding>) -> HashSet<Finding> {
    let mut by_kind: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for f in findings {
        by_kind.entry(f.kind).or_default().insert(f.detail);
    }
    let mut out = HashSet::new();
    for (kind, details) in by_kind {
        let n = details.len();
        for detail in details.into_iter().take(MAX_PER_KIND) {
            out.insert(Finding { kind, detail });
        }
        if n > MAX_PER_KIND {
            out.insert(Finding {
                kind,
                detail: format!(
                    "{} more {kind} findings not listed (cap {MAX_PER_KIND} per round)",
                    n - MAX_PER_KIND
                ),
            });
        }
    }
    out
}

/// One-shot findings remembered at most (a bounded dedup; see
/// [`Checker::report_once`]).
const MAX_ONCE: usize = 1024;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Checker {
    /// One-shot findings already reported (weakening environment, refused
    /// shutdown markers, stalls): they are events, not state, so they are
    /// never "cleared" (external audit NN-AUD-114).
    once: HashSet<Finding>,
    /// External audit NN-AUD-114: the findings each round recomputes.
    active: ActiveSet,
    /// Signed overlays are configuration, not drift (Tappa 10.8). R09c (lab
    /// PR 257): the agent's signed-overlay gate, through nn-core's `Vouch`.
    overlay_gate: Option<Arc<dyn nn_core::config::overlay_auth::Vouch>>,
    limits: LimitWatch,
    /// External audit EVD-014: how the watched paths resolved at start.
    mounts: MountWatch,
    /// The review of #567 (F2): the agent's own namespace's, and the
    /// watchdog's (with the pid it was read for).
    own_mounts: MountWatch,
    watchdog_mounts: (Option<u32>, MountWatch),
    /// Lot 359: the pin directory's lock, kept (the review of #569: its
    /// attempts and back-off).
    pin_lock: crate::anti_tamper::pin_lock::Keeper,
    watchdog_pidfile: PathBuf,
    own_files: Vec<String>,
    audit_log: Option<Arc<Mutex<AuditLog>>>,
    /// The review of #497 (D4): our units' drop-ins judged again at every
    /// round outside a window (a kept one stays writable by root).
    own_guard: Option<OwnDropinGuard>,
    /// Lot 389 (F2h-2): finalrd's remount of `/run` at the host's
    /// shutdown, as the rounds follow it.
    run_exec: RunExecWatch,
    /// Lot 2.6: the host's signals.
    signals: HostSignals,
}

/// Lot 389 (F2h-2): what the rounds keep of finalrd's remount of `/run` at
/// the host's shutdown ([`crate::shutdown_remount`]; `CLOCK_MONOTONIC`, µs).
#[derive(Debug, Default)]
struct RunExecWatch {
    /// The start of the last round that read PID 1's `/run` without the
    /// change.
    unchanged_at: u64,
    /// The run's first note of it as the host's shutdown's (one budget a
    /// run).
    first_note_at: Option<u64>,
    /// The review of #597 (P2-1): the change a note excused, while the
    /// shutdown it was noted for has not come — until the agent ends in
    /// it, or the High [`crate::shutdown_remount::NO_SHUTDOWN_KIND`].
    awaiting: Option<String>,
    /// The review of #597 (P2-1): that High signed — the run notes no more.
    not_come: bool,
}

/// The review of #497 (D4): what the round needs to judge our units' own
/// drop-ins again — whether a window is open (inside one the close judges
/// them), and the reloader a quarantine asks.
pub struct OwnDropinGuard {
    pub window: Arc<crate::anti_tamper::trusted_installer::TrustedInstallerOverride>,
    pub reloader: crate::systemd_reload::Reloader,
}

impl Checker {
    /// The review of #497 (D4): outside a window, our units' drop-ins
    /// judged again — the re-review (RR2): every one changed since the
    /// agent's install (its binary's ctime, [`crate::own_dropins::install_time`]),
    /// never one the operator had before it, which `install.sh --upgrade`
    /// lists and refuses first — the harmful ones quarantined, each a
    /// signed record, a reload asked when one moved; and (RR1) every one
    /// kept write-protected, with the environment files it names.
    fn own_dropins_round(&mut self, at_boot: bool) {
        let Some(g) = &self.own_guard else {
            return;
        };
        if g.window.is_window_open() {
            return;
        }
        // the short re-check of #497 (NB6): said, signed, never silent
        let Some(since) = crate::own_dropins::install_time() else {
            self.report_once(
                Finding {
                    kind: "own_dropin_round_skipped",
                    detail:
                        "the agent's install time cannot be read (/proc/self/exe's ctime): our \
                             units' drop-ins are not judged or protected by the integrity round"
                            .to_string(),
                },
                at_boot,
            );
            return;
        };
        let roots = unit_roots(Path::new("/"));
        let search: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
        let mut protector =
            crate::own_dropins::Protector::open(g.window.bpffs_root(), g.window.own_dropin_keys());
        let moved = crate::own_dropins::quarantine(
            &search,
            &crate::host_dropins::HostLimits::read(),
            crate::own_dropins::Pass {
                since,
                when: crate::own_dropins::AT_ROUND,
            },
            Path::new(crate::own_dropins::QUARANTINE_DIR),
            unix_now(),
            is_known_dropin,
            &mut |p| protector.protect(p),
        );
        protector.finish();
        if moved.iter().any(|m| m.to.is_some()) {
            g.reloader
                .request(crate::systemd_reload::Reason::OwnDropinQuarantined);
        }
        for m in moved {
            self.report_once(
                Finding {
                    kind: if m.to.is_some() {
                        "own_dropin_moved"
                    } else if crate::host_dropins::why_sets_hostile_env(&m.detail()) {
                        // lot 2.8i (the review of #689, F1): kept, and hostile
                        UNIT_ENV_HOSTILE
                    } else {
                        "own_dropin_not_moved"
                    },
                    detail: m.detail(),
                },
                at_boot,
            );
        }
        // the coordinator's decision on #497's `NN_` drop-ins: each `NN_`
        // setting a kept drop-in of ours gives our units is signed — an
        // informative record, a High alert for a switch that weakens the
        // agent — once per setting
        for n in crate::own_dropins::nn_settings(&search) {
            let (kind, alert) = n.record();
            let f = Finding {
                kind,
                detail: n.detail(),
            };
            if alert {
                self.report_once(f, at_boot);
            } else {
                self.record_once(f, at_boot);
            }
        }
        // the short re-check of #497 (RB1): a harmful drop-in from before
        // the install (a package's runs no installer's check) is never
        // moved by the round — reported, signed, with the remedy
        for h in crate::own_dropins::preinstall_harmful(
            &search,
            &crate::host_dropins::HostLimits::read(),
            since,
            is_known_dropin,
        ) {
            self.report_once(
                Finding {
                    // lot 2.8i (the review of #689, F1; its lab): bash's
                    // start-up variables or the loader's injection set by
                    // such a drop-in of ours — high, as the round's
                    kind: if crate::host_dropins::why_sets_hostile_env(&h.why) {
                        UNIT_ENV_HOSTILE
                    } else {
                        "own_dropin_preinstall_harmful"
                    },
                    detail: format!(
                        "{}: {}; not moved (it predates the install): remove it, or move it out \
                         inside a trusted-installer window (UPGRADE_NOTES_WAVE4.md §9)",
                        h.from.display(),
                        h.why
                    ),
                },
                at_boot,
            );
        }
    }

    /// This round's mount findings ([`mount_round`] on the live files);
    /// the review of #567 (F2): and the agent's own namespace's and the
    /// watchdog's ([`mount_round_in`]), where the agent and the watchdog
    /// read their paths; the review of #567 (F3): a state, run or config
    /// directory on a read-only file system.
    fn read_mounts(&mut self) -> Vec<Finding> {
        let host = crate::mountinfo::read_bytes(Path::new(MOUNTINFO_HOST));
        let host_copy = host.as_ref().ok().cloned();
        let mut out = mount_round(
            host,
            || crate::mountinfo::read_bytes(Path::new(MOUNTINFO_OWN)),
            &self.own_files,
            &mut self.mounts,
        );
        if let Some(host) = &host_copy {
            if let Ok(own) = crate::mountinfo::read_bytes(Path::new(MOUNTINFO_OWN)) {
                out.extend(mount_round_in(
                    &own,
                    "agent",
                    &self.own_files,
                    &mut self.own_mounts,
                    host,
                ));
            }
            match watchdog_of(&self.watchdog_pidfile) {
                Some(pid) => {
                    if self.watchdog_mounts.0 != Some(pid) {
                        self.watchdog_mounts = (
                            Some(pid),
                            MountWatch::auditing(crate::anti_tamper::mount_guard::points_now()),
                        );
                    }
                    if let Ok(wd) =
                        crate::mountinfo::read_bytes(Path::new(&format!("/proc/{pid}/mountinfo")))
                    {
                        out.extend(mount_round_in(
                            &wd,
                            "watchdog",
                            &self.own_files,
                            &mut self.watchdog_mounts.1,
                            host,
                        ));
                    }
                }
                None => self.watchdog_mounts.0 = None,
            }
        }
        // Lot 359 (the re-check 3 of #567, N4): the pin directory's lock the
        // start found in place, kept so — lost or changed, a High of its own
        // and made again (a transient unit running the unit's step), the
        // guard's held mounts then read again for its new id. The review of
        // #569: asked for again within the round, bounded (F5), and made
        // when the agent's unit started without it (F3)
        if let Some(host) = &host_copy {
            let in_unit = own_cgroup().as_deref() == Some(AGENT_UNIT_CGROUP);
            if self.pin_lock.watches(in_unit) {
                let root = crate::anti_tamper::pin_lock::pin_root();
                let until =
                    std::time::Instant::now() + crate::anti_tamper::pin_lock::REMAKE_DEADLINE;
                if let Some((kind, detail)) = self.pin_lock.round(
                    host,
                    &root,
                    || {
                        let out = crate::anti_tamper::pin_lock::remake(&root, until);
                        if out.in_place() {
                            if let Err(e) = crate::anti_tamper::mount_guard::wake_refresh(
                                Path::new(antitamper_bpf::DEFAULT_BPFFS_ROOT),
                            ) {
                                warn!(error = %format!("{e:#}"), "integrity: the mount guard's refresh not woken after the pin lock was made again");
                            }
                        }
                        out
                    },
                    std::thread::sleep,
                ) {
                    out.push(Finding { kind, detail });
                }
                // lot 367 (F3b-6): and in `nn-admin status` while it is
                // not in place
                show_pin_lock(self.pin_lock.status_line());
            }
        }
        // lot 2.6 (the S2 cross-check): and a degradation while it holds —
        // `nn-admin status` names it at once, before any row can be signed
        let read_only = read_only_state();
        hold_degradation(READ_ONLY_DEGRADATION, &read_only);
        out.extend(read_only);
        out.extend(refused_views(antitamper_bpf::kernel_roots::unanchored()));
        out
    }

    /// A one-shot finding, reported once. Lot 353 (the review of #563,
    /// point 5): once SIGNED — one whose record could not be signed is
    /// reported again at the next round. Whether it is signed (now or
    /// before).
    fn report_once(&mut self, f: Finding, at_boot: bool) -> bool {
        self.report_once_since(f, at_boot, None)
    }

    /// [`Self::report_once`]; lot 2.6: `since`, the unix second a one-shot
    /// finding whose row is late was found (`found_at` in the row).
    fn report_once_since(&mut self, f: Finding, at_boot: bool, since: Option<u64>) -> bool {
        if self.once.contains(&f) {
            return true;
        }
        if !self.record_detected_since(&f, at_boot, 0, since) {
            return false;
        }
        if self.once.len() >= MAX_ONCE {
            self.once.clear();
        }
        self.once.insert(f);
        true
    }

    /// A one-shot record that is no drift (an `NN_` setting of a kept
    /// drop-in of ours): signed, logged at INFO, reported once.
    fn record_once(&mut self, f: Finding, at_boot: bool) {
        if self.once.contains(&f) {
            return;
        }
        if self.once.len() >= MAX_ONCE {
            self.once.clear();
        }
        self.once.insert(f.clone());
        info!(kind = f.kind, detail = %f.detail, at_boot, "integrity: a setting of ours recorded");
        let extra = serde_json::json!({ "kind": f.kind, "detail": f.detail, "at_boot": at_boot });
        self.append(AUDIT_OP, extra, "recorded");
    }

    /// A drift's signed row (`reappeared`: its comebacks held back); lot
    /// 2.6: `since`, the unix second a finding whose row is late was first
    /// found (`found_at` in the row). Whether it is signed.
    fn record_detected_since(
        &self,
        f: &Finding,
        at_boot: bool,
        reappeared: u32,
        since: Option<u64>,
    ) -> bool {
        if f.kind == "bpffs_mount" {
            warn!(kind = f.kind, detail = %f.detail, at_boot, reappeared, "integrity: bpffs mounted outside /sys/fs/bpf");
        } else {
            error!(
                kind = f.kind,
                detail = %f.detail,
                at_boot,
                reappeared,
                "INTEGRITY DRIFT — systemd/kernel state around the agent changed outside the agent"
            );
        }
        let mut extra =
            serde_json::json!({ "kind": f.kind, "detail": f.detail, "at_boot": at_boot });
        // lot 353: a mount over the agent's paths or the kernel's views it
        // reads (pre-alpha R003, X6) is High too; lot 357: the mount guard's
        // kinds ([`high_kind`])
        if f.kind == "own_dropin_weakening"
            || f.kind == "mount_over_protected"
            || f.kind == "agent_restart_loop"
            || f.kind == "fuse_aborted"
            || f.kind == "stuck_recovery_failed"
            || f.kind == "signed_records_failed"
            || f.kind == "cgroup_root_changed"
            || high_kind(f.kind)
        {
            extra["severity"] = "high".into();
        }
        // lot 353: a restart loop is a degradation of the agent's status
        // (`nn-admin status`) for the rest of this run
        if f.kind == "agent_restart_loop" {
            crate::boot::degradation::report(RESTART_LOOP_DEGRADATION, &f.detail);
        }
        // lot 359 (P3 e): the watchdog's failed pin handle, the same way
        if f.kind == PIN_HANDLE_FAILED {
            crate::boot::degradation::report(PIN_HANDLE_FAILED, &f.detail);
        }
        if reappeared > 0 {
            extra["reappeared"] = reappeared.into();
        }
        if let Some(t) = since {
            extra["found_at"] = t.into();
            extra["signed_late"] = true.into();
        }
        self.append(AUDIT_OP, extra, "detected")
    }

    fn record_cleared(&self, f: &Finding, at_boot: bool, reappeared: u32) {
        warn!(
            kind = f.kind,
            detail = %f.detail,
            reappeared,
            "integrity drift cleared — the state reported earlier is gone"
        );
        let mut extra =
            serde_json::json!({ "kind": f.kind, "detail": f.detail, "at_boot": at_boot });
        if reappeared > 0 {
            extra["reappeared"] = reappeared.into();
        }
        self.append(CLEARED_OP, extra, "cleared");
    }

    /// Whether the row is signed (no audit log: not).
    fn append(&self, op: &str, extra: serde_json::Value, result: &str) -> bool {
        append_entry(self.audit_log.as_ref(), op, extra, result)
    }

    /// A `config_overlay` finding for a known overlay whose content carries
    /// a valid signature (a `nn-admin config overlay set`) is not drift.
    fn overlay_is_signed(&self, f: &Finding) -> bool {
        let Some(gate) = &self.overlay_gate else {
            return false;
        };
        let Some(path) = f.detail.split(" (").next() else {
            return false;
        };
        let path = Path::new(path);
        let Some(kind) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(nn_proto::admin_signed_payload::OverlayKind::from_keyword)
        else {
            return false;
        };
        gate.is_signed(kind, path)
    }

    /// The state findings of this round (everything but one-shot events).
    fn collect_round(&mut self) -> Vec<Finding> {
        let mut c = Vec::new();
        // External audit EVD-011: one list for the drop-ins and the copies.
        let roots = unit_roots(Path::new("/"));
        let search: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
        c.extend(unit_dropins(&search));
        // Lot 273c (the review of #492, C1): the host's type- and slice-wide
        // drop-ins whose value harms our units, each a signed drift while
        // it is there; nothing is moved (`crate::host_dropins`).
        let harms = crate::host_dropins::harmful(&search, &crate::host_dropins::HostLimits::read());
        // Lot 273d: while it holds, a degradation too — `nn-admin status`,
        // the manifest, the heartbeat — and the warning the window's grant
        // gives (`nn-admin trusted-installer-grant`).
        crate::host_dropins::note_degradation(&harms);
        // lot 2.8i (the review of #689, F1): bash's start-up variables, the
        // loader's injection — hostile, signed high
        let env_hostile = crate::host_dropins::sets_shell_env;
        c.extend(harms.into_iter().map(|h| Finding {
            kind: match h.kind {
                crate::host_dropins::Kind::Harmful if env_hostile(&h) => UNIT_ENV_HOSTILE,
                crate::host_dropins::Kind::Harmful => "unit_dropin_harmful",
                crate::host_dropins::Kind::BreaksAgent => "unit_dropin_breaks_agent",
            },
            detail: h.detail(),
        }));
        c.extend(unit_shadows(&search));
        // Lot 2.8i (the review of #689, F1): the same variables in the
        // service manager's own environment (`systemctl set-environment`),
        // which every unit started after gets — read over its private
        // socket, bounded; not read, nothing found
        if let Some(lines) = crate::host_dropins::manager_env_findings(
            Path::new(antitamper_bpf::systemd_bus::PRIVATE_SOCKET),
            Duration::from_secs(1),
        ) {
            c.extend(lines.into_iter().map(|detail| Finding {
                kind: UNIT_ENV_HOSTILE,
                detail,
            }));
        }
        // Lot 273d (the review of #492): the guarded sysctls; a harmful
        // value the kernel could not refuse (set before the start, inside
        // a window) put back.
        // Lot 2.6 (C106b): `kernel.ftrace_enabled` noted before the restore
        note_ftrace_first(Path::new("/"));
        c.extend(
            crate::sysctl_guard::check(
                Path::new("/"),
                antitamper_bpf::cgroup_floors::Host::read().mem_total,
                true,
            )
            .into_iter()
            .map(|s| Finding {
                kind: s.kind,
                detail: s.detail,
            }),
        );
        // Lot 2.0: the keyboard's SysRq mask, read only — one that lets the
        // keyboard signal processes is an advisory while it holds (the
        // host's setting: never rewritten; widening it is refused outside a
        // window by the sysctl judges)
        if let Some(detail) = crate::sysctl_guard::sysrq_posture(Path::new("/")) {
            c.push(Finding {
                kind: "sysrq_keyboard_signals",
                detail,
            });
        }
        c.extend(
            config_overlays(Path::new(CONFIG_DIR))
                .into_iter()
                .filter(|f| !self.overlay_is_signed(f)),
        );
        c.extend(self.read_mounts());
        // Lot 2.6: the host's signals (the agent's directories resolving
        // elsewhere, its file systems near full, the file-handle limits, a
        // cgroup tree that is not the unified one)
        let window_open = self
            .own_guard
            .as_ref()
            .is_some_and(|g| g.window.is_window_open());
        c.extend(self.signals.state(&self.own_files, window_open));
        // the rollback takes its gate inside the take-down's tree window
        let tree_open = self
            .own_guard
            .as_ref()
            .is_some_and(|g| g.window.tree_window_open());
        c.extend(rollback_lock_finding(
            Path::new(crate::upgrade_rollback::ROLLBACK_LOCK_PATH),
            window_open || tree_open,
        ));
        c.extend(rollback_refused_finding(
            Path::new(crate::upgrade_rollback::ROLLBACK_REFUSED_PATH),
            "found its copies changed since the backup",
        ));
        c.extend(rollback_refused_finding(
            Path::new(crate::upgrade_rollback::ROLLBACK_UNPLACED_PATH),
            "could not place every file",
        ));
        // Fix round 3 of #567: the pins of the objects the agent holds —
        // outside a trusted-installer window (inside one the installer
        // removes them; nothing is pinned again behind it)
        if !self
            .own_guard
            .as_ref()
            .is_some_and(|g| g.window.is_window_open())
        {
            c.extend(held_pin_findings(
                antitamper_bpf::held::vanished(),
                antitamper_bpf::held::repin,
            ));
        }
        // External audit DEP-001: an admin private key on the host (the
        // bootstrap key install.sh writes, until the operator moves it
        // offline) is a credential for whoever is root here. Seen through
        // PID 1's mount namespace when it can be reached (the unit's own
        // view of /root is read-only, not hidden, so either works).
        let root = if antitamper_bpf::kernel_roots::metadata("/proc/1/root/").is_ok() {
            Path::new("/proc/1/root")
        } else {
            Path::new("/")
        };
        for path in crate::host_hardening::admin_keys_on_host(root) {
            c.push(Finding {
                kind: "admin_key_on_host",
                detail: format!(
                    "{path}: an admin private key on this host lets root release COMBAT, \
                     open trusted-installer windows and sign overlays — move it offline"
                ),
            });
        }
        // External audit NN-AUD-113: the units' limits apply when the agent
        // runs as its unit — in its cgroup, or moved out of it while the
        // unit's cgroup exists. A manual run elsewhere keeps the observed
        // baseline (and cgroup v1 hosts read no cgroup metrics).
        let now = limits(&self.watchdog_pidfile);
        let expected = if self.limits.armed {
            Vec::new()
        } else {
            let in_unit = now
                .iter()
                .any(|(n, v)| n == LIMIT_CGROUP && v == AGENT_UNIT_CGROUP);
            let unit_exists = antitamper_bpf::kernel_roots::is_dir(
                Path::new("/sys/fs/cgroup").join(AGENT_UNIT_CGROUP.trim_start_matches('/')),
            );
            if in_unit || unit_exists {
                expected_limits()
            } else {
                Vec::new()
            }
        };
        c.extend(self.limits.observe(&now, &expected));
        c
    }

    /// Lot 389 (F2h-2): finalrd's `remount,exec /run` at the host's
    /// shutdown ([`crate::shutdown_remount`]) — the round's
    /// `mount_attrs_changed` of it signed once as a note
    /// ([`crate::shutdown_remount::RUN_EXEC_KIND`], `recorded`) and, once
    /// that note is signed, taken out of the round's findings, when every
    /// fact of the rule holds; otherwise it stays this round's finding,
    /// judged as before. The review of #597 (P2-1): a note awaits its
    /// shutdown — the High [`crate::shutdown_remount::NO_SHUTDOWN_KIND`]
    /// when a later round finds it did not come, whatever `/run` is then.
    /// `started`: when this round began (`CLOCK_MONOTONIC`, µs).
    fn judge_run_exec(&mut self, findings: &mut Vec<Finding>, started: u64, at_boot: bool) {
        self.judge_run_exec_with(
            findings,
            started,
            at_boot,
            crate::shutdown_remount::system_state,
            crate::shutdown_remount::read_facts,
        );
    }

    /// [`Self::judge_run_exec`] with systemd's state given by `state`
    /// (asked only while a note awaits its shutdown) and the host's facts
    /// read by `read` (`unchanged_at_us`, `already_signed`, `noted_for`;
    /// tests).
    fn judge_run_exec_with(
        &mut self,
        findings: &mut Vec<Finding>,
        started: u64,
        at_boot: bool,
        state: impl FnOnce() -> Option<String>,
        read: impl FnOnce(u64, bool, Option<u64>) -> crate::shutdown_remount::RunExecFacts,
    ) {
        let noted_for = self
            .run_exec
            .first_note_at
            .map(|t| started.saturating_sub(t) / 1_000_000);
        // the review of #597 (P2-1): the shutdown a note was signed for, not
        // come — signed High once, `/run` put back or not
        if let (Some(noted), Some(secs)) = (self.run_exec.awaiting.clone(), noted_for) {
            if let Some(why) = crate::shutdown_remount::shutdown_not_come(secs, state) {
                let high = Finding {
                    kind: crate::shutdown_remount::NO_SHUTDOWN_KIND,
                    detail: format!(
                        "{noted} — a remount noted as the host's shutdown ({}), but the host did \
                         not shut down: {why}",
                        crate::shutdown_remount::RUN_EXEC_KIND
                    ),
                };
                if self.report_once(high, at_boot) {
                    self.run_exec.awaiting = None;
                    self.run_exec.not_come = true;
                }
            }
        }
        let Some(detail) = self.mounts.run_made_exec.clone() else {
            self.run_exec.unchanged_at = started;
            return;
        };
        let f = Finding {
            kind: "mount_attrs_changed",
            detail,
        };
        // a run whose noted shutdown did not come notes no more
        if self.run_exec.not_come {
            return;
        }
        let already_signed = self.active.history.get(&f).is_some_and(|h| h.reported);
        let facts = read(self.run_exec.unchanged_at, already_signed, noted_for);
        let Some(why) = facts.shutdown_not_drift() else {
            return;
        };
        let note = Finding {
            kind: crate::shutdown_remount::RUN_EXEC_KIND,
            detail: format!("{} — {why}", f.detail),
        };
        // the degradation leaves the round only once its note is signed
        if self.note_once(note, at_boot) {
            findings.retain(|x| *x != f);
            self.run_exec.first_note_at.get_or_insert(started);
            self.run_exec.awaiting.get_or_insert(f.detail);
        }
    }

    /// Lot 389: a one-shot note signed `recorded`, as [`Self::record_once`],
    /// remembered only once signed: whether it is (now or before).
    fn note_once(&mut self, f: Finding, at_boot: bool) -> bool {
        if self.once.contains(&f) {
            return true;
        }
        info!(kind = f.kind, detail = %f.detail, at_boot, "integrity: recorded, no drift");
        let extra = serde_json::json!({ "kind": f.kind, "detail": f.detail, "at_boot": at_boot });
        if !self.append(AUDIT_OP, extra, "recorded") {
            return false;
        }
        if self.once.len() >= MAX_ONCE {
            self.once.clear();
        }
        self.once.insert(f);
        true
    }

    /// External audit WDG-001: the shutdown markers the watchdog refused,
    /// signed; the file is removed once every row is — the mini-hunt of the
    /// review of #668: it was removed whatever the appends did, and a
    /// refusal found while the audit log could not be written was lost.
    fn sign_rejected_shutdowns(&mut self, rejected: &Path, at_boot: bool) {
        let found = rejected_shutdowns(rejected);
        if found.is_empty() {
            return;
        }
        let signed: Vec<bool> = cap_per_kind(found)
            .into_iter()
            .map(|f| self.report_once(f, at_boot))
            .collect();
        if signed.iter().all(|s| *s) {
            let _ = crate::anchored::remove_file(rejected);
        }
    }

    /// Lot 2.6 (A10; the review of #668, P2-2): the host's one-shot events
    /// signed — those that waited first, with when they were found
    /// (`found_at`, `signed_late`), then this round's (`new`, found at unix
    /// second `now`). One whose row is not written waits for the next round
    /// ([`PendingEvents`]): the kernel's comparison is made once a boot and
    /// a clock's step is seen once, so a row lost to a read-only or full
    /// audit log was an event lost for good.
    fn sign_events(&mut self, new: Vec<Finding>, at_boot: bool, now: u64) {
        let waiting = self.signals.pending.take();
        let all = waiting
            .into_iter()
            .map(|(f, t)| (f, Some(t)))
            .chain(new.into_iter().map(|f| (f, None)));
        for (f, since) in all {
            if !self.report_once_since(f.clone(), at_boot, since) {
                self.signals.pending.keep(f, since.unwrap_or(now));
            }
        }
        if self.signals.pending.waiting.is_empty() {
            for f in self.signals.pending.not_kept(now) {
                if !self.report_once_since(f.clone(), at_boot, Some(now)) {
                    self.signals.pending.keep(f, now);
                }
            }
        }
    }

    /// Diff this round's state findings against the last round's and
    /// record what appeared and what went away.
    ///
    /// Lot 2.6: a row that could not be written (the audit log on a
    /// read-only or full file system) is not taken as signed: the finding is
    /// emitted again at every round until its row is written — with when it
    /// was first found — and one that ended before then is signed as found
    /// and ended at the first round that can write.
    fn apply(&mut self, findings: Vec<Finding>, now: u64, at_boot: bool) {
        for e in self.active.update(cap_per_kind(findings), now) {
            match e {
                Emit::Detected {
                    f,
                    reappeared,
                    since,
                } => {
                    if self.record_detected_since(&f, at_boot, reappeared, since) {
                        self.active.signed(&f);
                    } else {
                        self.active.not_signed(&f, reappeared, since.unwrap_or(now));
                    }
                }
                Emit::Cleared { f, reappeared } => self.record_cleared(&f, at_boot, reappeared),
                Emit::Ended {
                    f,
                    reappeared,
                    since,
                } => {
                    if self.record_detected_since(&f, at_boot, reappeared, Some(since)) {
                        self.record_cleared(&f, at_boot, 0);
                    } else {
                        self.active.ended_not_signed(f, reappeared, since);
                    }
                }
            }
        }
    }

    fn round(&mut self, at_boot: bool) {
        let started = crate::kernel_state::monotonic_ns() / 1000;
        let mut findings = self.collect_round();
        self.judge_run_exec(&mut findings, started, at_boot);
        self.apply(findings, unix_now(), at_boot);
        // Lot 2.6 (A10): a boot on an older kernel (the first round), a step
        // of the wall clock — each signed once, a late one when it can be
        let mut events = self.signals.events();
        // Lot 273c (the review of #490): resource values the registration
        // found below their floors and restored (at the attach, at a
        // window's close): each a signed drift. The mini-hunt of the review
        // of #668: taken once, they wait like the events (a row that failed
        // lost them)
        events.extend(
            antitamper_bpf::cgroup_floors::take_restores()
                .into_iter()
                .map(|r| Finding {
                    kind: if r.ok {
                        "limit_floor_restored"
                    } else {
                        "limit_floor_not_restored"
                    },
                    detail: r.detail(),
                }),
        );
        self.sign_events(events, at_boot, unix_now());
        self.own_dropins_round(at_boot);
        // External audit WDG-001: shutdown markers the watchdog refused
        // (forged, replayed or stale) while the agent was down.
        self.sign_rejected_shutdowns(Path::new(nn_proto::shutdown_marker::REJECTED_PATH), at_boot);
        // External audit DEP-004: the watchdog's holds (no agent after a
        // respawn, or the restart ceiling) while the agent was down.
        // Lot 353 (the review of #563, point 5): never dropped — taken
        // whole first (renamed: the watchdog's later records go to a fresh
        // file), removed only once every one of them is signed; a round
        // whose audit appends fail keeps them for the next.
        take_holds(Path::new(nn_proto::watchdog_hold::HOLD_PATH), |found| {
            // every one reported (no short circuit), then whether all are
            let signed: Vec<bool> = cap_per_kind(found)
                .into_iter()
                .map(|f| self.report_once(f, at_boot))
                .collect();
            signed.iter().all(|s| *s)
        });
    }
}

/// One signed entry of the agent itself (`key_fp` `agent-self`).
fn append_entry(
    audit_log: Option<&Arc<Mutex<AuditLog>>>,
    op: &str,
    extra: serde_json::Value,
    result: &str,
) -> bool {
    let Some(log) = audit_log else { return false };
    let draft = AuditEntryDraft {
        op: op.to_string(),
        extra,
        key_fp: "agent-self".to_string(),
        cosigner_fps: Vec::new(),
        result: result.to_string(),
        client_pid: std::process::id(),
        client_uid: 0,
        client_comm: "northnarrow-agent".to_string(),
        client_exe: None,
    };
    match log.lock().append(draft) {
        Ok(_) => true,
        Err(e) => {
            warn!(error = format!("{e:#}"), "integrity: audit entry failed");
            false
        }
    }
}

/// A finding another task of the agent detected between two rounds (the
/// admin socket's own watch, external audit WDG-007): an ERROR and one
/// signed `integrity_drift`, as a round records one. The caller bounds
/// how often.
/// Lot 374: a finding of the witness's bookkeeping (`witness::is_note`)
/// signed as a note — op [`crate::witness::WITNESS_OP`], an INFO line —
/// never as a drift of the host.
pub fn record_note(audit_log: Option<&Arc<Mutex<AuditLog>>>, f: &Finding) {
    tracing::info!(kind = f.kind, detail = %f.detail, "witness: recorded");
    let extra = serde_json::json!({ "kind": f.kind, "detail": f.detail });
    append_entry(audit_log, crate::witness::WITNESS_OP, extra, "recorded");
}

/// Lot 374: a finding signed as [`record_note`] when it is the witness's
/// bookkeeping, else as [`report_event`].
pub fn report_or_note(audit_log: Option<&Arc<Mutex<AuditLog>>>, f: &Finding) {
    if crate::witness::is_note(f.kind) {
        record_note(audit_log, f);
    } else {
        report_event(audit_log, f);
    }
}

pub fn report_event(audit_log: Option<&Arc<Mutex<AuditLog>>>, f: &Finding) {
    error!(
        kind = f.kind,
        detail = %f.detail,
        at_boot = false,
        "INTEGRITY DRIFT — the agent's runtime state changed outside the agent"
    );
    let mut extra = serde_json::json!({ "kind": f.kind, "detail": f.detail, "at_boot": false });
    if high_kind(f.kind) {
        extra["severity"] = "high".into();
    }
    append_entry(audit_log, AUDIT_OP, extra, "detected");
}

/// Lot 2.2 (the review of #644): the end of a finding another task of the
/// agent signed with [`report_event`] (`integrity_drift_cleared`, the same
/// kind and detail): the status no longer lists it.
pub fn report_cleared(audit_log: Option<&Arc<Mutex<AuditLog>>>, f: &Finding) {
    warn!(
        kind = f.kind,
        detail = %f.detail,
        "integrity drift cleared — the state reported earlier is gone"
    );
    let extra = serde_json::json!({ "kind": f.kind, "detail": f.detail, "at_boot": false });
    append_entry(audit_log, CLEARED_OP, extra, "cleared");
}

/// Start the check (from `main`, once the audit log exists). R09c (lab PR
/// 257): the gate is nn-core's [`Vouch`](nn_core::config::overlay_auth::Vouch),
/// the agent's `OverlayGate`.
pub fn spawn<G: nn_core::config::overlay_auth::Vouch + 'static>(
    audit_log: Option<Arc<Mutex<AuditLog>>>,
    watchdog_pidfile: PathBuf,
    overlay_gate: Option<Arc<G>>,
    own_guard: Option<OwnDropinGuard>,
) {
    let vars = lossy_vars(std::env::vars_os());
    let mut own_files = Vec::new();
    if let Ok(exe) = antitamper_bpf::kernel_roots::current_exe().and_then(|p| p.canonicalize()) {
        if let Some(dir) = exe.parent() {
            for f in ["northnarrow-agent", "northnarrow-watchdog", "nn-admin"] {
                own_files.push(dir.join(f).to_string_lossy().to_string());
            }
        }
    }
    // Lot 357 (re-check 3 of #563, R3-1): the integrity round reads the
    // agent's configuration and run directories beneath descriptors taken
    // now (`crate::anchored`): the watchdog's pidfile, holds and refused
    // markers, the overlays. Already anchored by their logs, a no-op.
    crate::anchored::anchor(&watchdog_pidfile);
    crate::anchored::anchor(Path::new(nn_proto::watchdog_hold::HOLD_PATH));
    crate::anchored::anchor(&Path::new(CONFIG_DIR).join("audit.log"));
    let mut checker = Checker {
        once: HashSet::new(),
        active: ActiveSet::default(),
        overlay_gate: overlay_gate.map(|g| g as Arc<dyn nn_core::config::overlay_auth::Vouch>),
        limits: LimitWatch::default(),
        mounts: MountWatch::auditing(crate::anti_tamper::mount_guard::points_now()),
        own_mounts: MountWatch::auditing(crate::anti_tamper::mount_guard::points_now()),
        watchdog_mounts: (None, MountWatch::default()),
        pin_lock: Default::default(),
        watchdog_pidfile,
        own_files,
        audit_log,
        own_guard,
        run_exec: RunExecWatch {
            unchanged_at: crate::kernel_state::monotonic_ns() / 1000,
            ..RunExecWatch::default()
        },
        signals: HostSignals::default(),
    };
    // Lot 2.6 (C1): the agent's directories as they resolve at its start
    let own = checker.own_files.clone();
    checker.signals.baseline(&own);
    for f in weakening_env(&vars) {
        checker.report_once(f, true);
    }
    for f in removed_setting_env(&vars) {
        checker.report_once(f, true);
    }
    let args = lossy_args(std::env::args_os());
    for f in weakening_flags(&args) {
        checker.report_once(f, true);
    }
    // External audit EVD-014: the mount baseline is the agent's start, not
    // the first round 15 s later (the round reports what it finds then).
    let _ = checker.read_mounts();
    info!(
        every_secs = BASE_SECS,
        jitter_pct = 20,
        "self-integrity check armed (unit drop-ins, set-property limits, oom_score_adj, mounts, admin keys on the host)"
    );
    // Lot 2.6 (A13): the agent's free heap back to the kernel every
    // [`TRIM_EVERY`], from this round (no thread of its own: see HeapTrim)
    let mut trim = HeapTrim::new(std::time::Instant::now());
    tokio::spawn(async move {
        // the watchdog registers a few seconds after the agent
        tokio::time::sleep(Duration::from_secs(15)).await;
        // Lot 353 (pre-alpha Phase 3, X6): the round's reads of the kernel's
        // files go beneath the roots the start anchored
        // (`antitamper_bpf::kernel_roots`), and the round runs off the
        // runtime's worker: its read of the agent's own `memory.max`
        // through a FUSE mounted over `/sys/fs/cgroup` held a worker, and
        // the admin socket stopped answering the watchdog.
        crate::runtime::off_the_runtime(|| checker.round(true));
        loop {
            let nap = jittered(Duration::from_secs(BASE_SECS));
            let t0 = std::time::Instant::now();
            tokio::time::sleep(nap).await;
            let late = t0.elapsed().saturating_sub(nap);
            if late > Duration::from_secs(STALL_SLACK_SECS) {
                // keyed by the start of the stall so each one is reported once
                let at = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
                    .saturating_sub(late.as_secs());
                checker.report_once(
                    Finding {
                        kind: "agent_stalled",
                        detail: format!("did not run for ~{} s (from unix {at}): cgroup freeze, stopped VM, starvation or memory throttling (its MemoryHigh)", late.as_secs()),
                    },
                    false,
                );
            }
            crate::runtime::off_the_runtime(|| checker.round(false));
            if trim.due(std::time::Instant::now()) {
                crate::runtime::off_the_runtime(trim_heap);
            }
        }
    });
}

/// Lot 2.6 (A13): how often the integrity round gives the agent's free
/// heap back to the kernel.
pub const TRIM_EVERY: Duration = Duration::from_secs(300);

/// Lot 2.6 (A13): when the integrity round trims the agent's heap — the
/// first round [`TRIM_EVERY`] after the last trim (or the round's start).
/// The round's, not a thread's of its own: the agent's binary is also its
/// sandboxed worker (`--worker`), which refuses its sandbox while its
/// process runs a second thread, and the start's first steps run on one
/// thread — a trim thread started in `main` broke both.
#[derive(Debug)]
pub struct HeapTrim {
    last: std::time::Instant,
}

impl HeapTrim {
    pub fn new(now: std::time::Instant) -> Self {
        HeapTrim { last: now }
    }

    /// Whether a trim is due at `now`; if so, the next one is
    /// [`TRIM_EVERY`] after it.
    pub fn due(&mut self, now: std::time::Instant) -> bool {
        if now.saturating_duration_since(self.last) < TRIM_EVERY {
            return false;
        }
        self.last = now;
        true
    }
}

/// `malloc_trim(0)`: the free pages of every malloc arena back to the
/// kernel (only free memory). Whether glibc released any; `false` off
/// glibc.
pub fn trim_heap() -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: malloc_trim takes glibc's own arena locks and touches only
        // free chunks; no Rust allocation or invariant is involved.
        unsafe { libc::malloc_trim(0) == 1 }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        false
    }
}

// ── Lot 2.6: the host's signals ─────────────────────────────────────────
//
// What the host can do to the agent without touching it, which the hooks do
// not refuse (or not yet), signed by the round while it holds: a path of
// the agent that resolves elsewhere (an ancestor renamed or exchanged), its
// evidence file systems near full, the host's file-handle limits below the
// agent's need, a cgroup tree that is not the unified one; and, once each,
// a boot on an older kernel than the last one and a step of the wall clock.

/// Lot 2.6 (the S2 cross-check, C1): a directory of the agent's — its own,
/// those of its binaries and units — that no longer resolves to the inode
/// it had at the agent's start (an ancestor renamed or exchanged moves the
/// tree from under the paths the next start reads). High.
pub const PATH_MOVED: &str = "protected_path_moved";
/// Lot 2.6 (J3): a state, run or config directory's file system with less
/// than [`STORAGE_FLOOR_BYTES`] or [`STORAGE_INODES_FLOOR`] inodes left.
pub const STORAGE_LOW: &str = "storage_low";
/// Lot 2.6 (J3): that file system full (under [`STORAGE_FULL_BYTES`]):
/// the agent's reserve released to sign it. High.
pub const STORAGE_FULL: &str = "storage_full";
/// Lot 2.6 (I2): `fs.file-max` below the host's need (every new file and
/// socket of a process without `CAP_SYS_ADMIN` — the agent's — fails). High.
pub const FILE_MAX_LOW: &str = "file_max_low";
/// Lot 2.6 (I2): `fs.nr_open` below the agent's own hard `RLIMIT_NOFILE`
/// (its unit's next start fails to set its `LimitNOFILE=`). High.
pub const NR_OPEN_LOW: &str = "nr_open_low";
/// Lot 2.6 (A10): this boot runs an older kernel than the last boot the
/// agent saw. High.
pub const KERNEL_OLDER: &str = "kernel_older_than_last_boot";
/// Lot 2.6 (A10): the wall clock stepped by more than [`CLOCK_JUMP_SECS`]
/// against the boot clock between two rounds.
pub const CLOCK_JUMP: &str = "clock_jump";
/// Lot 2.6 (A10): `/sys/fs/cgroup` is not the unified (v2) tree: a hybrid
/// or legacy host.
pub const CGROUP_NOT_UNIFIED: &str = "cgroup_not_unified";

pub const STORAGE_FLOOR_BYTES: u64 = 64 << 20;
pub const STORAGE_FULL_BYTES: u64 = 1 << 20;
pub const STORAGE_INODES_FLOOR: u64 = 1024;
/// Lot 2.6 (J3): fewer inodes left than this is a full file system too.
pub const STORAGE_FULL_INODES: u64 = 16;
/// Lot 2.6 (J3): the inodes left of a file system that counts none.
pub const INODES_NOT_COUNTED: u64 = u64::MAX;
/// Lot 2.6 (J3): the reserve the agent keeps on its state directory's file
/// system, released when it is full.
pub const STORAGE_RESERVE: &str = "/var/lib/northnarrow/storage.reserve";
pub const STORAGE_RESERVE_BYTES: u64 = 8 << 20;
/// The kernel's own floor of `fs.file-max` (`NR_FILE`).
pub const FILE_MAX_FLOOR: u64 = 8192;
pub const CLOCK_JUMP_SECS: i64 = 2;
/// Lot 2.6 (A10): the boot id and kernel release of the last boot the agent
/// ran in.
pub const LAST_BOOT_KERNEL: &str = "/var/lib/northnarrow/last-boot-kernel";

const TMPFS_MAGIC: i64 = 0x0102_1994;

/// A path's `(dev, ino)` as it resolves now (`None`: it does not).
fn resolved(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Lot 2.6 (C1): the directories the round watches — the agent's own, those
/// of its binaries (`own_files`) and units (only directories: an upgrade
/// replaces files, never these).
pub fn watched_dirs(own_files: &[String]) -> Vec<String> {
    let mut out: Vec<String> = vec![
        CONFIG_DIR.to_string(),
        crate::anti_tamper::filesystem::STATE_DIR.to_string(),
        "/run/northnarrow".to_string(),
    ];
    let parents = own_files
        .iter()
        .map(String::as_str)
        .chain(
            crate::anti_tamper::filesystem::BINARY_AND_UNIT_PATHS
                .iter()
                .copied()
                .filter(|p| p.starts_with("/etc/") || p.starts_with("/usr/")),
        )
        .filter_map(|p| Path::new(p).parent().and_then(|d| d.to_str()))
        .map(str::to_string)
        .collect::<Vec<_>>();
    for d in parents {
        if !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

/// Lot 2.6 (C1): each watched directory's `(dev, ino)` at the baseline
/// against now — one that resolved then and resolves elsewhere or nowhere
/// now is a [`PATH_MOVED`] finding.
pub fn moved_dirs(
    base: &[(String, Option<(u64, u64)>)],
    now: &dyn Fn(&str) -> Option<(u64, u64)>,
) -> Vec<Finding> {
    base.iter()
        .filter_map(|(p, was)| {
            let was = (*was)?;
            let is = now(p);
            (is != Some(was)).then(|| Finding {
                kind: PATH_MOVED,
                detail: match is {
                    Some((d, i)) => format!(
                        "{p} resolves to inode {d}:{i}, not {}:{} as at the agent's start: an \
                         ancestor renamed or exchanged — the next start reads its files there",
                        was.0, was.1
                    ),
                    None => format!(
                        "{p} no longer resolves (inode {}:{} at the agent's start): an ancestor \
                         renamed or exchanged — the next start reads its files there",
                        was.0, was.1
                    ),
                },
            })
        })
        .collect()
}

/// Lot 2.6 (J3): one file system's room, in words. `avail_inodes` is
/// [`INODES_NOT_COUNTED`] on a file system that counts none (btrfs, a
/// tmpfs without `nr_inodes`): judged by its bytes alone.
///
/// Lot 2.6 (the lab, alma9): a finding is its kind and its text, and the
/// round signs a new one (and clears the last) whenever the text changes —
/// the room left, written into it, moved at every round of a busy host and
/// a file system that stayed near full was a drift and its clearing every
/// 30 s. The text names the threshold crossed, never the room left (the
/// agent's debug log has it).
pub fn storage_finding(dir: &str, avail_bytes: u64, avail_inodes: u64) -> Option<Finding> {
    let found = if avail_bytes < STORAGE_FULL_BYTES {
        Some(Finding {
            kind: STORAGE_FULL,
            detail: format!(
                "{dir}: its file system is full (less than {} MiB left): the agent's records \
                 there fail",
                STORAGE_FULL_BYTES >> 20
            ),
        })
    } else if avail_inodes < STORAGE_FULL_INODES {
        Some(Finding {
            kind: STORAGE_FULL,
            detail: format!(
                "{dir}: its file system has no inode left (fewer than {STORAGE_FULL_INODES}): \
                 the agent's new files there (a rotated record, a replaced state file) fail"
            ),
        })
    } else if avail_bytes < STORAGE_FLOOR_BYTES || avail_inodes < STORAGE_INODES_FLOOR {
        let floor = if avail_inodes == INODES_NOT_COUNTED {
            format!(
                "less than {} MiB left; uncounted inodes",
                STORAGE_FLOOR_BYTES >> 20
            )
        } else {
            format!(
                "less than {} MiB or {STORAGE_INODES_FLOOR} inodes left",
                STORAGE_FLOOR_BYTES >> 20
            )
        };
        Some(Finding {
            kind: STORAGE_LOW,
            detail: format!("{dir}: its file system is near full ({floor})"),
        })
    } else {
        None
    };
    if found.is_some() {
        tracing::debug!(
            dir,
            avail_bytes,
            avail_inodes,
            "integrity: a file system of the agent's is near full or full"
        );
    }
    found
}

/// The inodes left that `statvfs` reports for a file system that counts no
/// inodes (`f_files` 0: btrfs, a tmpfs mounted without `nr_inodes`).
fn inodes_left(files: u64, ffree: u64) -> u64 {
    if files == 0 {
        INODES_NOT_COUNTED
    } else {
        ffree
    }
}

/// A file system's room: the bytes and inodes left to the agent (uid 0,
/// [`agent_blocks`]), and the file system's id.
type Room = (u64, u64, u64);

/// ext2, ext3 and ext4's `statfs` type.
const EXT_SUPER_MAGIC: u64 = 0xEF53;

/// Lot 2.6 (the review of #668, P2-3): the free blocks the agent can write
/// — it writes as uid 0, and ext2/3/4 keep their reserved blocks (5% by
/// default) for uid 0 (`s_resuid`), so there it has `f_bfree`, not the
/// `f_bavail` of an unprivileged writer. Judged by `f_bavail`, any user who
/// filled the file system (a download on a desktop) raised a false High
/// `storage_full` — "the agent's records there fail" while they did not —
/// and made the agent give its reserve to the writer filling it. Every
/// other file system (XFS, btrfs, tmpfs, ZFS, NFS) keeps no blocks for uid
/// 0: there `f_bavail` is what the agent has too (on btrfs the one that
/// counts its metadata; on NFS the server's answer for its mapped user).
fn agent_blocks(magic: Option<u64>, bfree: u64, bavail: u64) -> u64 {
    if magic == Some(EXT_SUPER_MAGIC) {
        bfree.max(bavail)
    } else {
        bavail
    }
}

/// `statvfs` of `dir` (and its type): its [`Room`].
fn room(dir: &str) -> Option<Room> {
    let c = std::ffi::CString::new(dir).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a zeroed out-buffer.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let magic = crate::fs_type::magic_of_path(Path::new(dir));
    Some((
        agent_blocks(magic, st.f_bfree as u64, st.f_bavail as u64)
            .saturating_mul(st.f_frsize as u64),
        inodes_left(st.f_files as u64, st.f_ffree as u64),
        st.f_fsid as u64,
    ))
}

/// Lot 2.6 (the lab): the state directory's protection, set by the start
/// once it exists ([`set_state_protection`]). The directory is `chattr +i`
/// and its entries are the agent's alone: a file of the round's own there
/// (its kernel record, its storage reserve) is made or removed only with
/// the `+i` lifted in the shared dance (the rotations' own), and a new one
/// is protected like the logs beside it. Without it (a test, a start whose
/// protection failed) the entries are made directly, as the logs are then.
static STATE_PROTECTION: std::sync::OnceLock<Arc<dyn crate::chainlog::ProtectionManager>> =
    std::sync::OnceLock::new();

/// Lot 2.6 (the lab): the start hands the round the state directory's
/// protection (once; a second call changes nothing).
pub fn set_state_protection(p: Arc<dyn crate::chainlog::ProtectionManager>) {
    let _ = STATE_PROTECTION.set(p);
}

fn state_protection() -> &'static dyn crate::chainlog::ProtectionManager {
    match STATE_PROTECTION.get() {
        Some(p) => p.as_ref(),
        None => &crate::chainlog::NoProtection,
    }
}

/// Lot 2.6 (the lab): `path`, a file of the state directory, made (or
/// replaced) by `make` inside `prot`'s dance, its inode then protected; the
/// inode it replaces leaves the protected set first (review 80: a freed
/// inode number, protected, is the next file's). Whether it was made.
fn make_state_file(
    prot: &dyn crate::chainlog::ProtectionManager,
    path: &Path,
    make: &mut dyn FnMut() -> std::io::Result<()>,
    unmade: &mut Unmade,
) -> bool {
    if crate::anchored::symlink_metadata(path).is_ok() {
        let _ = prot.release(path);
    }
    let made = prot
        .with_mutable_dir(&mut || make().map_err(anyhow::Error::from))
        .and_then(|()| prot.register_active(path));
    if let Err(e) = &made {
        unmade.say(path, e);
    }
    made.is_ok()
}

/// Lot 2.6 (the lab): the round's own files it could not make, each said
/// once per run (the round tries again at every round) — kept by the
/// round ([`HostSignals`]), never process-wide.
#[derive(Debug, Default)]
struct Unmade(Vec<PathBuf>);

impl Unmade {
    fn say(&mut self, path: &Path, e: &anyhow::Error) {
        if self.0.len() < 8 && !self.0.iter().any(|p| p == path) {
            self.0.push(path.to_path_buf());
            warn!(error = %format!("{e:#}"), path = %path.display(), "integrity: a file of the round's own not made (tried again at every round)");
        }
    }
}

/// Lot 2.6 (J3): the reserve made where there is room for it and it is
/// missing (`fallocate`, so its blocks are the file system's for real),
/// inside `prot`'s dance. Whether it is in place.
fn keep_reserve(
    path: &Path,
    avail_bytes: u64,
    prot: &dyn crate::chainlog::ProtectionManager,
    unmade: &mut Unmade,
) -> bool {
    use std::os::fd::AsRawFd;
    if reserve_kept(path) {
        return true;
    }
    if avail_bytes < STORAGE_FLOOR_BYTES + 2 * STORAGE_RESERVE_BYTES {
        return false;
    }
    let mut make = || {
        let f = crate::anchored::open(
            path,
            libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC,
            0o600,
        )?;
        // SAFETY: an open descriptor and a range from 0.
        if unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, STORAGE_RESERVE_BYTES as libc::off_t) }
            != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    make_state_file(prot, path, &mut make, unmade)
}

/// Lot 2.6 (J3): whether the reserve at `path` is in place (a regular
/// file of its full size).
fn reserve_kept(path: &Path) -> bool {
    crate::anchored::metadata(path).is_ok_and(|m| m.is_file() && m.len() >= STORAGE_RESERVE_BYTES)
}

/// Lot 2.6 (J3): the reserve released (removed inside `prot`'s dance, its
/// inode out of the protected set first: its blocks and its inode given
/// back) — whether it was there.
fn release_reserve(path: &Path, prot: &dyn crate::chainlog::ProtectionManager) -> bool {
    if crate::anchored::symlink_metadata(path).is_err() {
        return false;
    }
    let _ = prot.release(path);
    prot.with_mutable_dir(&mut || crate::anchored::remove_file(path).map_err(anyhow::Error::from))
        .is_ok()
}

/// Lot 2.6 (J3): the round's storage findings — each distinct file system of
/// the state, run and config directories once; the reserve released first
/// when the state's is full (the finding's row then has room), and made
/// again once there is room.
fn storage_round(unmade: &mut Unmade) -> Vec<Finding> {
    storage_round_with(
        &STATE_DIRS,
        Path::new(STORAGE_RESERVE),
        &room,
        state_protection(),
        unmade,
    )
}

/// [`storage_round`] on `dirs`, the reserve at `reserve`, the room read by
/// `room`, the directory's protection `prot` (tests).
fn storage_round_with(
    dirs: &[&str],
    reserve: &Path,
    room: &dyn Fn(&str) -> Option<Room>,
    prot: &dyn crate::chainlog::ProtectionManager,
    unmade: &mut Unmade,
) -> Vec<Finding> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for d in dirs {
        let Some((bytes, inodes, fsid)) = room(d) else {
            continue;
        };
        if seen.contains(&fsid) {
            continue;
        }
        seen.push(fsid);
        let ours = reserve.parent().is_some_and(|p| p == Path::new(d));
        // the review of #668 (P2-1): while the reserve is not in place
        // (released to sign a full file system, or not made yet) its room
        // is counted as used — releasing it made room for the row only:
        // the file system stays full until it has room beyond the reserve
        // (the release alone cleared `storage_full` at the next round,
        // the disk still full)
        let (judged_bytes, judged_inodes) = if ours && !reserve_kept(reserve) {
            (
                bytes.saturating_sub(STORAGE_RESERVE_BYTES),
                if inodes == INODES_NOT_COUNTED {
                    inodes
                } else {
                    inodes.saturating_sub(1)
                },
            )
        } else {
            (bytes, inodes)
        };
        match storage_finding(d, judged_bytes, judged_inodes) {
            Some(mut f) if f.kind == STORAGE_FULL && ours => {
                // the same text at every round while it holds (released
                // at its first): one finding, not one per round
                if release_reserve(reserve, prot) {
                    warn!(reserve = %reserve.display(), "integrity: the state's file system is full: the agent's reserve released to sign it");
                }
                f.detail.push_str(&format!(
                    "; the agent's reserve there ({} MiB) is not kept while it is full",
                    STORAGE_RESERVE_BYTES >> 20
                ));
                out.push(f);
            }
            Some(f) => out.push(f),
            None if ours => {
                keep_reserve(reserve, bytes, prot, unmade);
            }
            None => {}
        }
    }
    out
}

/// Lot 2.6 (I2): `fs.file-max` against the handles in use
/// (`/proc/sys/fs/file-nr`: allocated, unused, max) and `fs.nr_open`
/// against the agent's own hard `RLIMIT_NOFILE`.
pub fn file_limit_findings(file_nr: &str, nr_open: Option<u64>, nofile_hard: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut f = file_nr.split_whitespace().map(|n| n.parse::<u64>().ok());
    if let (Some(Some(allocated)), Some(_), Some(Some(max))) = (f.next(), f.next(), f.next()) {
        let need = FILE_MAX_FLOOR.max(allocated + allocated / 4 + 1024);
        if max < need {
            out.push(Finding {
                kind: FILE_MAX_LOW,
                // the handles in use move at every round: not in the
                // text (one finding while it holds)
                detail: format!(
                    "fs.file-max is {max}, below the file handles in use plus a quarter and 1024 \
                     (at least {FILE_MAX_FLOOR}): new files and sockets of the agent fail"
                ),
            });
        }
    }
    if let Some(n) = nr_open {
        if n < nofile_hard {
            out.push(Finding {
                kind: NR_OPEN_LOW,
                detail: format!(
                    "fs.nr_open is {n}, below the agent's file limit {nofile_hard}: its unit's \
                     next start fails to set LimitNOFILE="
                ),
            });
        }
    }
    out
}

/// The round's file limits; a read that fails is an error (the round keeps
/// the findings it had: never cleared by a failed read).
fn file_limits_round() -> std::io::Result<Vec<Finding>> {
    let file_nr = antitamper_bpf::kernel_roots::read_to_string(Path::new("/proc/sys/fs/file-nr"))?;
    let nr_open = antitamper_bpf::kernel_roots::read_to_string(Path::new("/proc/sys/fs/nr_open"))?;
    // a value that is not a number (no kernel writes one) judges nothing
    let nr_open = nr_open.trim().parse::<u64>().ok();
    let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: a zeroed out-buffer for this process's limit.
    let hard = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
        lim.rlim_max as u64
    } else {
        0
    };
    Ok(file_limit_findings(&file_nr, nr_open, hard))
}

/// Lot 2.6 (A10): `/sys/fs/cgroup`'s file system type, and whether a
/// unified tree sits below it.
pub fn cgroup_finding(fs_type: Option<i64>, unified_below: bool) -> Option<Finding> {
    (fs_type? == TMPFS_MAGIC).then(|| Finding {
        kind: CGROUP_NOT_UNIFIED,
        detail: if unified_below {
            "/sys/fs/cgroup is a hybrid tree (cgroup v1 controllers, v2 at \
             /sys/fs/cgroup/unified): the agent's cgroup limits and its CPU and memory watches \
             read the v2 tree only"
                .to_string()
        } else {
            "/sys/fs/cgroup is a legacy (cgroup v1) tree: the agent's cgroup limits and its CPU \
             and memory watches have no v2 tree to read"
                .to_string()
        },
    })
}

fn cgroup_round() -> Option<Finding> {
    use std::os::fd::AsRawFd;
    let dir = match antitamper_bpf::kernel_roots::open(
        "/sys/fs/cgroup",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    ) {
        Ok(d) => d,
        Err(_) => return None,
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: an open descriptor and a zeroed out-buffer.
    let t = (unsafe { libc::fstatfs(dir.as_raw_fd(), &mut st) } == 0).then_some(st.f_type as i64);
    cgroup_finding(
        t,
        antitamper_bpf::kernel_roots::is_dir(Path::new("/sys/fs/cgroup/unified")),
    )
}

/// Lot 2.6 (A10): a kernel release's numbers before its first letter
/// (`6.8.0-49-generic` → 6, 8, 0, 49; `5.14.0-611.5.1.el9_7.x86_64` →
/// 5, 14, 0, 611, 5, 1): what two releases are compared by. A flavour's
/// digits (`-64k`, `amd64`, `el9_7`) are none of them.
pub fn release_numbers(release: &str) -> Vec<u64> {
    let version = release
        .find(|c: char| c.is_ascii_alphabetic())
        .map_or(release, |i| &release[..i]);
    version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .take(8)
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// The review of #668 (P3-2): a kernel release's flavour — what follows its
/// version numbers (`generic`, `aws`, `azure`, `el9_7.x86_64`,
/// `deb13-cloud-amd64`), its digits left out, so an Enterprise Linux minor
/// (`el9_5`, `el9_7`) or a Debian release is the same flavour.
pub fn release_flavour(release: &str) -> String {
    release
        .find(|c: char| c.is_ascii_alphabetic())
        .map_or("", |i| &release[i..])
        .chars()
        .filter(|c| !c.is_ascii_digit())
        .collect()
}

/// The review of #668 (P3-2): a release's upstream version, the numbers
/// before its first `-` or `+` (`6.8.0-1016-aws` → 6, 8, 0).
pub fn upstream_numbers(release: &str) -> Vec<u64> {
    release_numbers(release.split(['-', '+']).next().unwrap_or(release))
}

/// Lot 2.6 (A10): the last boot's record (`<boot id> <release>`) against
/// this boot's — a different boot on an older kernel is a [`KERNEL_OLDER`]
/// finding.
///
/// The review of #668 (P3-2): two releases of one flavour are compared by
/// all their numbers; of two flavours, by their upstream version only —
/// Ubuntu numbers its cloud and OEM kernels' ABI apart from the generic one
/// (`6.8.0-1016-aws` is no newer than `6.8.0-49-generic`), and a switch
/// from one to the other was a High downgrade held until acknowledged.
pub fn older_kernel(last: &str, boot_id: &str, release: &str) -> Option<Finding> {
    let mut it = last.split_whitespace();
    let (last_boot, last_release) = (it.next()?, it.next()?);
    if last_boot == boot_id {
        return None;
    }
    let (was_flavour, is_flavour) = (release_flavour(last_release), release_flavour(release));
    let same = was_flavour == is_flavour;
    let (was, is) = if same {
        (release_numbers(last_release), release_numbers(release))
    } else {
        (upstream_numbers(last_release), upstream_numbers(release))
    };
    (!was.is_empty() && !is.is_empty() && is < was).then(|| Finding {
        kind: KERNEL_OLDER,
        detail: format!(
            "this boot runs kernel {release}, older than {last_release} of the last boot the agent \
             ran in: a downgrade (an older kernel may lack the hooks and fixes the agent was \
             proven on){}",
            if same {
                String::new()
            } else {
                format!(
                    "; another flavour ({} before, {} now): their upstream versions compared",
                    flavour_name(&was_flavour),
                    flavour_name(&is_flavour)
                )
            }
        ),
    })
}

fn flavour_name(f: &str) -> &str {
    if f.is_empty() { "none" } else { f }
}

/// Lot 2.6 (A10): this boot's kernel against the last one recorded, and
/// this boot recorded for the next: the finding, and whether this boot is
/// recorded. A read of the kernel's own views that fails is an error: the
/// next round tries again (a try, [`HostSignals::events`]).
fn kernel_round(unmade: &mut Unmade) -> std::io::Result<(Option<Finding>, bool)> {
    let boot_id =
        antitamper_bpf::kernel_roots::read_to_string(Path::new("/proc/sys/kernel/random/boot_id"))?
            .trim()
            .to_string();
    let release =
        antitamper_bpf::kernel_roots::read_to_string(Path::new("/proc/sys/kernel/osrelease"))?
            .trim()
            .to_string();
    Ok(kernel_record_round(
        Path::new(LAST_BOOT_KERNEL),
        &boot_id,
        &release,
        state_protection(),
        unmade,
    ))
}

/// [`kernel_round`] on the record at `path` (tests): this boot (`boot_id`,
/// `release`) against it, and recorded in it.
///
/// The review of #668 (P3-1): a record that cannot be read — a directory,
/// a FIFO, a symbolic link, one past its bound — was an error at every
/// round: never compared, never written again, and every later boot
/// silent. Now it is this boot's comparison [`KERNEL_OLDER`] as
/// unverifiable (a downgrade is not ruled out), signed, and the record is
/// written again.
fn kernel_record_round(
    path: &Path,
    boot_id: &str,
    release: &str,
    prot: &dyn crate::chainlog::ProtectionManager,
    unmade: &mut Unmade,
) -> (Option<Finding>, bool) {
    let (last, found) = match crate::anchored::read_bounded(path, 256) {
        Ok(b) => {
            let last = String::from_utf8_lossy(&b).to_string();
            let found = older_kernel(&last, boot_id, release);
            (Some(last), found)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(e) => (
            None,
            Some(Finding {
                kind: KERNEL_OLDER,
                detail: format!(
                    "this boot's kernel {release} is unverifiable against the last boot the agent \
                     ran in: its record {} cannot be read ({e}) — a downgrade is not ruled out; \
                     the record is written again",
                    path.display()
                ),
            }),
        ),
    };
    let mut recorded = true;
    if last.as_deref().and_then(|l| l.split_whitespace().next()) != Some(boot_id) {
        let body = format!("{boot_id} {release}\n");
        // Lot 2.6 (the lab): the state directory is `chattr +i` — a plain
        // replace was refused (EPERM) and no boot was ever recorded
        let mut write = || crate::anchored::replace_file(path, body.as_bytes(), 0o600);
        recorded = make_state_file(prot, path, &mut write, unmade);
    }
    (found, recorded)
}

/// Lot 2.6 (the lab): the rounds that try to record this boot's kernel
/// before giving up for the run (about ten minutes).
pub const KERNEL_RECORD_TRIES: u32 = 20;

/// Lot 2.6 (A10): the wall clock against the boot clock, round to round.
#[derive(Debug, Default)]
struct ClockWatch {
    /// `CLOCK_REALTIME - CLOCK_BOOTTIME` at the last round, ns.
    offset: Option<i128>,
}

impl ClockWatch {
    /// A step past [`CLOCK_JUMP_SECS`] since the last reading (`realtime`
    /// and `boottime` in ns). Suspend moves both clocks alike; NTP's slew
    /// moves the offset by milliseconds.
    fn step(&mut self, realtime: i128, boottime: i128) -> Option<Finding> {
        let now = realtime - boottime;
        let was = self.offset.replace(now)?;
        let delta = now - was;
        (delta.abs() > i128::from(CLOCK_JUMP_SECS) * 1_000_000_000).then(|| Finding {
            kind: CLOCK_JUMP,
            detail: format!(
                "the wall clock stepped {} by {:.3} s against the boot clock (at unix {}): \
                 the records' times across it are not comparable",
                if delta > 0 { "forward" } else { "back" },
                delta.abs() as f64 / 1e9,
                realtime / 1_000_000_000
            ),
        })
    }

    fn round(&mut self) -> Option<Finding> {
        let ns = |clock| {
            let mut t: libc::timespec = unsafe { std::mem::zeroed() };
            // SAFETY: a valid clock id and a zeroed out-buffer.
            (unsafe { libc::clock_gettime(clock, &mut t) } == 0)
                .then(|| i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec))
        };
        let (r, b) = (ns(libc::CLOCK_REALTIME)?, ns(libc::CLOCK_BOOTTIME)?);
        self.step(r, b)
    }
}

/// Lot 2.6: what the round keeps of the host's signals.
#[derive(Debug, Default)]
struct HostSignals {
    /// The watched directories and how they resolved at the baseline.
    dirs: Vec<(String, Option<(u64, u64)>)>,
    /// A trusted-installer window was open at a round since the baseline:
    /// the next round outside one takes a new baseline.
    window_seen: bool,
    clock: ClockWatch,
    kernel_done: bool,
    /// Lot 2.6 (the lab): the comparison was made (its finding handed on).
    kernel_compared: bool,
    /// Lot 2.6 (the lab): the rounds that tried to record this boot.
    kernel_tries: u32,
    /// The file limits' findings of the last round that read them.
    file_limits: Vec<Finding>,
    /// Lot 2.6 (the lab): the round's own files it could not make.
    unmade: Unmade,
    /// The review of #668 (P2-2): the events whose row is not written yet.
    pending: PendingEvents,
}

/// The one-shot events that wait at most ([`PendingEvents`]).
pub const MAX_PENDING_EVENTS: usize = 64;

/// The review of #668 (P2-2): the host's one-shot events whose row a round
/// could not write, each with the unix second it was found: signed by the
/// next round that can. Bounded: past [`MAX_PENDING_EVENTS`] an event is
/// counted, never kept, and the count is signed — one row of its kind —
/// once those that waited are.
#[derive(Debug, Default)]
struct PendingEvents {
    waiting: Vec<(Finding, u64)>,
    /// Per kind: the first event not kept, and how many were not.
    dropped: BTreeMap<&'static str, (Finding, u32)>,
}

impl PendingEvents {
    fn keep(&mut self, f: Finding, since: u64) {
        if self.waiting.len() < MAX_PENDING_EVENTS {
            self.waiting.push((f, since));
        } else {
            let n = &mut self.dropped.entry(f.kind).or_insert((f.clone(), 0)).1;
            *n = n.saturating_add(1);
            warn!(kind = f.kind, detail = %f.detail, "integrity: an event not kept while the audit log cannot be written (counted)");
        }
    }

    fn take(&mut self) -> Vec<(Finding, u64)> {
        std::mem::take(&mut self.waiting)
    }

    /// The counts of the events not kept, one finding of each kind (unix
    /// second `now` in its text: each count is a row of its own).
    fn not_kept(&mut self, now: u64) -> Vec<Finding> {
        std::mem::take(&mut self.dropped)
            .into_iter()
            .map(|(kind, (f, n))| Finding {
                detail: format!(
                    "{n} more {kind} events found while the audit log could not be written, not \
                     kept (cap {MAX_PENDING_EVENTS} waiting; counted until unix {now})"
                ),
                ..f
            })
            .collect()
    }
}

impl HostSignals {
    fn baseline(&mut self, own_files: &[String]) {
        self.dirs = watched_dirs(own_files)
            .into_iter()
            .map(|d| {
                let r = resolved(&d);
                (d, r)
            })
            .collect();
    }

    /// The state findings of this round (`window_open`: a window is open).
    fn state(&mut self, own_files: &[String], window_open: bool) -> Vec<Finding> {
        let mut out = self.dirs_round(own_files, window_open);
        out.extend(storage_round(&mut self.unmade));
        match file_limits_round() {
            Ok(f) => self.file_limits = f,
            Err(e) => {
                warn!(error = %e, "integrity: the file limits not read — the last reading stays")
            }
        }
        out.extend(self.file_limits.iter().cloned());
        out.extend(cgroup_round());
        out
    }

    /// The watched directories judged: none inside a window, a new baseline
    /// at the first round after one.
    fn dirs_round(&mut self, own_files: &[String], window_open: bool) -> Vec<Finding> {
        if window_open {
            self.window_seen = true;
        } else if self.window_seen {
            self.window_seen = false;
            self.baseline(own_files);
        } else {
            return moved_dirs(&self.dirs, &resolved);
        }
        Vec::new()
    }

    /// Lot 2.6 (the lab): the kernel's comparison of a round — its finding
    /// handed on once; the record tried again at the next rounds until it
    /// is written (at most [`KERNEL_RECORD_TRIES`]).
    fn kernel_compared(&mut self, found: Option<Finding>, recorded: bool) -> Option<Finding> {
        let first = !self.kernel_compared;
        self.kernel_compared = true;
        self.kernel_tries = self.kernel_tries.saturating_add(1);
        self.kernel_done = recorded || self.kernel_tries >= KERNEL_RECORD_TRIES;
        if self.kernel_done && !recorded {
            warn!(
                "integrity: this boot's kernel not recorded for the next (the state directory refused it)"
            );
        }
        found.filter(|_| first)
    }

    /// This round's comparison of the kernel ([`kernel_round`]): its finding,
    /// handed on once.
    fn kernel_read(&mut self, read: std::io::Result<(Option<Finding>, bool)>) -> Option<Finding> {
        match read {
            Ok((f, recorded)) => self.kernel_compared(f, recorded),
            Err(e) => {
                warn!(error = %e, "integrity: this boot's kernel not compared yet");
                self.kernel_not_read();
                None
            }
        }
    }

    /// The review of #668 (P3-1): this boot's kernel not read (its views
    /// refused): a try too — the round gives up after
    /// [`KERNEL_RECORD_TRIES`], never warns every 30 s for good.
    fn kernel_not_read(&mut self) {
        self.kernel_tries = self.kernel_tries.saturating_add(1);
        if self.kernel_tries >= KERNEL_RECORD_TRIES {
            self.kernel_done = true;
            warn!("integrity: this boot's kernel not compared (its views refused at every try)");
        }
    }

    /// The one-shot findings of this round.
    fn events(&mut self) -> Vec<Finding> {
        let mut out = Vec::new();
        if !self.kernel_done {
            let read = kernel_round(&mut self.unmade);
            out.extend(self.kernel_read(read));
        }
        out.extend(self.clock.round());
        out
    }
}

/// Lot 2.6 (C106b): `kernel.ftrace_enabled` noted (its degradation,
/// `sysctl_guard::note_ftrace`) BEFORE the round's guarded sysctls put a
/// harmful value back: the manifest's refresh notes it every 5 s, but a
/// refresh late on a busy runtime let the round restore a 0 it had not
/// noted, and the blinding was signed only as the restore. Now the
/// degradation is signed in either order.
fn note_ftrace_first(root: &Path) {
    if !matches!(
        crate::sysctl_guard::note_ftrace(root),
        crate::sysctl_guard::Ftrace::On
    ) {
        warn!("integrity: kernel.ftrace_enabled is not on at the round — noted before its restore");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lot 2.2 (the review of #644, F3, F4): a preloaded library in a role
    /// process and a foreign cgroup program on the agent's cgroups are
    /// signed High.
    #[test]
    fn the_role_watch_s_findings_are_high() {
        assert!(high_kind(crate::anti_tamper::role_watch::PRELOAD_KIND));
        assert!(high_kind(
            crate::anti_tamper::role_watch::CGROUP_FOREIGN_KIND
        ));
        assert!(!high_kind("bpffs_mount"));
    }

    /// Lot 2.4b (fix rounds 3 and 4 of #662): an upgrade's handover adopted
    /// on a pin root the agent proved its own, and a start that proved
    /// none (P2-A), are signed High.
    #[test]
    fn the_handover_s_root_findings_are_high() {
        use crate::anti_tamper::handover as ho;
        assert!(high_kind(ho::HANDOVER_ROOT_TAKEN_KIND));
        assert!(high_kind(ho::HANDOVER_ROOT_UNPROVEN_KIND));
    }

    /// Lot 357 (re-check 3 of #563, R3-1 and R3-3): the integrity round's
    /// reads and writes of the agent's own directories — the overlays, the
    /// watchdog's pidfile, its holds and refused markers, the cross-view's
    /// status — resolve beneath the directory the start anchored. The
    /// directory moved away and another laid at its path is what a mount
    /// over it is to a by-path read: each step still meets the anchored one.
    #[test]
    fn the_integrity_round_reads_its_directories_beneath_their_anchors() {
        let t = tempfile::TempDir::new().unwrap();
        let run = t.path().join("run");
        let away = t.path().join("away");
        std::fs::create_dir(&run).unwrap();
        std::fs::write(run.join("watchdog.pid"), "4242\n").unwrap();
        std::fs::write(run.join("x.local"), "anchored").unwrap();
        let rejected = nn_proto::shutdown_marker::RejectedRecord {
            at: 1_800_000_000,
            agent_pid: 7,
            reason: "replayed".into(),
            sha256: "ab".into(),
        };
        std::fs::write(
            run.join("agent.shutdown_rejected"),
            serde_json::to_string(&rejected).unwrap() + "\n",
        )
        .unwrap();
        std::fs::write(run.join("watchdog.hold"), "not json\n").unwrap();
        crate::anchored::anchor(&run.join("watchdog.pid"));
        std::fs::rename(&run, &away).unwrap();
        std::fs::create_dir(&run).unwrap();
        std::fs::write(run.join("watchdog.pid"), "1\n").unwrap();
        std::fs::write(run.join("y.local"), "laid over").unwrap();

        let overlays = config_overlays(&run);
        assert_eq!(overlays.len(), 1, "{overlays:?}");
        assert!(overlays[0].detail.contains("x.local"), "{overlays:?}");
        assert_eq!(
            crate::anchored::read_bounded(&run.join("watchdog.pid"), 64).unwrap(),
            b"4242\n"
        );
        let found = rejected_shutdowns(&run.join("agent.shutdown_rejected"));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].detail.contains("agent pid 7"));
        let mut signed = 0;
        take_holds(&run.join("watchdog.hold"), |f| {
            signed = f.len();
            true
        });
        assert_eq!(signed, 1);
        assert!(!away.join("watchdog.hold").exists() && !away.join("watchdog.hold.taken").exists());
        crate::anchored::replace_file(&run.join("bpf-foreign"), b"status", 0o600).unwrap();
        assert_eq!(std::fs::read(away.join("bpf-foreign")).unwrap(), b"status");
        assert!(!run.join("bpf-foreign").exists());
        assert!(!away.join(".bpf-foreign.tmp").exists());
        // the path laid over is untouched
        assert_eq!(std::fs::read(run.join("watchdog.pid")).unwrap(), b"1\n");
    }

    #[test]
    fn rejected_shutdown_markers_become_findings() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("agent.shutdown_rejected");
        assert!(rejected_shutdowns(&path).is_empty());
        let rec = nn_proto::shutdown_marker::RejectedRecord {
            at: 1_800_000_000,
            agent_pid: 4242,
            reason: "the admin signatures do not authorise it".to_string(),
            sha256: "ab".repeat(32),
        };
        std::fs::write(
            &path,
            format!("{}\nnot json\n", serde_json::to_string(&rec).unwrap()),
        )
        .unwrap();
        let f = rejected_shutdowns(&path);
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|x| x.kind == "shutdown_marker_rejected"));
        assert!(f[0].detail.contains("agent pid 4242"), "{}", f[0].detail);
        assert!(f[1].detail.contains("not json"), "{}", f[1].detail);
        // lot 311 (F4): a line with a byte that is not UTF-8 costs itself
        // only (on main the whole file read as nothing: no finding at all)
        let mut body = serde_json::to_string(&rec).unwrap().into_bytes();
        body.extend_from_slice(b"\n\xff\n");
        std::fs::write(&path, body).unwrap();
        let f = rejected_shutdowns(&path);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f[0].detail.contains("agent pid 4242"), "{}", f[0].detail);
    }

    /// External audit DEP-004: a hold the watchdog recorded becomes a
    /// finding, with the unit state that tells a failed or skipped start.
    /// Lab PR 216: a vanished watchdog is a finding of its own kind, with
    /// what replaced it.
    #[test]
    fn a_watchdog_gone_is_a_finding() {
        use crate::posture::exempt::WatchdogResolution as R;
        let f = watchdog_gone(
            4242,
            &R::Verified {
                pid: 4343,
                start_ticks: 1,
            },
        );
        assert_eq!(f.kind, "watchdog_gone");
        assert!(
            f.detail.contains("pid 4242") && f.detail.contains("pid 4343"),
            "{}",
            f.detail
        );
        let f = watchdog_gone(4242, &R::NotPresent);
        assert!(f.detail.contains("absent"), "{}", f.detail);
        let f = watchdog_gone(
            4242,
            &R::Unverifiable {
                pid: 1,
                reason: String::new(),
            },
        );
        assert!(f.detail.contains("no watchdog is verified"), "{}", f.detail);
    }

    /// Lot 388 (the triage of #595, a): the watchdog's exit is a death but
    /// for a clean stop of its own in the host's shutdown, inside a signed
    /// window or during the agent's own stop — each condition alone, every
    /// combination, both sides.
    #[test]
    fn watchdog_exit_is_a_death_unless_a_clean_stop_in_the_host_s_or_the_operator_s_stop() {
        for bits in 0u8..16 {
            let e = WatchdogExit {
                clean: bits & 1 != 0,
                host_shutdown: bits & 2 != 0,
                window_open: bits & 4 != 0,
                agent_stopping: bits & 8 != 0,
            };
            let stop = e.clean && (e.host_shutdown || e.window_open || e.agent_stopping);
            assert_eq!(watchdog_exit_is_a_death(&e), !stop, "{e:?}");
        }
        // a host that runs normally: every exit a death, clean or not
        assert!(watchdog_exit_is_a_death(&WatchdogExit {
            clean: true,
            ..WatchdogExit::default()
        }));
        // a kill, an OOM, a crash (its pidfile left) inside a window, in the
        // host's shutdown or the agent's stop: a death
        assert!(watchdog_exit_is_a_death(&WatchdogExit {
            clean: false,
            host_shutdown: true,
            window_open: true,
            agent_stopping: true,
        }));
        let why = |e: WatchdogExit| e.stop_not_death().unwrap_or("a death");
        let clean = WatchdogExit {
            clean: true,
            ..WatchdogExit::default()
        };
        assert!(
            why(WatchdogExit {
                host_shutdown: true,
                ..clean
            })
            .contains("systemd-shutdown")
        );
        assert!(
            why(WatchdogExit {
                window_open: true,
                ..clean
            })
            .contains("window")
        );
        assert!(
            why(WatchdogExit {
                agent_stopping: true,
                ..clean
            })
            .contains("the agent's own stop")
        );
    }

    /// Lot 388 (the triage of #595, a): what the round signs — the death
    /// (`watchdog_gone`, held until acknowledged) for a watchdog killed while
    /// the host runs normally, or whose pidfile stayed (a kill, an OOM, a
    /// crash; a successor's) whatever the moment; the note
    /// (`watchdog_stopped`, op witness, never held) for its own clean stop in
    /// the host's shutdown, a window or the agent's stop.
    #[test]
    fn a_watchdog_stopped_with_the_host_is_a_note_and_one_killed_is_a_held_death() {
        use crate::posture::exempt::WatchdogResolution as R;
        use nn_evidence::held::{Hold, hold_of};
        let shutdown = WatchdogExit {
            host_shutdown: true,
            ..WatchdogExit::default()
        };
        // the normal reboot of the lab (lot 387, r1): pidfile absent, PID 1
        // systemd-shutdown
        let f = watchdog_exit_finding(3700, &R::NotPresent, shutdown);
        assert_eq!(f.kind, crate::witness::WATCHDOG_STOPPED);
        assert!(crate::witness::is_note(f.kind));
        assert_ne!(hold_of(f.kind, "detected"), Hold::UntilAcknowledged);
        assert!(
            f.detail.contains("pid 3700") && f.detail.contains("systemd-shutdown"),
            "{}",
            f.detail
        );
        for e in [
            WatchdogExit {
                window_open: true,
                ..WatchdogExit::default()
            },
            WatchdogExit {
                agent_stopping: true,
                ..WatchdogExit::default()
            },
        ] {
            assert_eq!(
                watchdog_exit_finding(3700, &R::NotPresent, e).kind,
                crate::witness::WATCHDOG_STOPPED,
                "{e:?}"
            );
        }
        // the host running normally: a death, its pidfile gone or not
        for now in [
            R::NotPresent,
            R::Unverifiable {
                pid: 3700,
                reason: String::new(),
            },
        ] {
            let f = watchdog_exit_finding(3700, &now, WatchdogExit::default());
            assert_eq!(f.kind, "watchdog_gone", "{now:?}");
            assert!(!crate::witness::is_note(f.kind));
            assert_eq!(hold_of(f.kind, "detected"), Hold::UntilAcknowledged);
        }
        // its pidfile left (a SIGKILL in the window, an OOM) or a successor's,
        // in every stop: a death
        let all = WatchdogExit {
            clean: false,
            host_shutdown: true,
            window_open: true,
            agent_stopping: true,
        };
        for now in [
            R::Unverifiable {
                pid: 3700,
                reason: String::new(),
            },
            R::InvalidPidfile {
                reason: String::new(),
            },
            R::ExeMismatch {
                pid: 3700,
                resolved: std::path::PathBuf::from("/usr/bin/sleep"),
            },
            R::Verified {
                pid: 3800,
                start_ticks: 1,
            },
        ] {
            assert_eq!(
                watchdog_exit_finding(3700, &now, all).kind,
                "watchdog_gone",
                "{now:?}"
            );
        }
        // `clean` is the round's own reading of `now`, never the caller's
        let f = watchdog_exit_finding(
            3700,
            &R::Verified {
                pid: 3800,
                start_ticks: 1,
            },
            WatchdogExit {
                clean: true,
                ..shutdown
            },
        );
        assert_eq!(f.kind, "watchdog_gone");
    }

    /// Lot 353 (named, pre-alpha Phase 3 X6): the watchdog's stuck recovery
    /// and its restart loop are signed under their own kinds — the loop
    /// High, and a degradation of the agent's status — naming what failed.
    #[test]
    fn a_stuck_recovery_and_a_restart_loop_are_signed() {
        // lot 370: the registry is read here — no test resets it meanwhile
        // (they reset it holding this lock; this read flaked in the gates)
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        use nn_proto::watchdog_hold as wh;
        let dir = tempfile::tempdir().unwrap();
        let holds = dir.path().join("watchdog.hold");
        let rec = |reason: &str, detail: &str| wh::HoldRecord {
            at: 1_800_000_000,
            agent_pid: 4242,
            reason: reason.to_string(),
            detail: detail.to_string(),
            unit_state: None,
        };
        std::fs::write(
            &holds,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&rec(
                    wh::REASON_STUCK_UNRESPONSIVE,
                    "the agent did not answer 2 STATUS pings in a row"
                ))
                .unwrap(),
                serde_json::to_string(&rec(wh::REASON_AGENT_RESTART_LOOP, "3 stuck recoveries"))
                    .unwrap(),
            ),
        )
        .unwrap();
        let f = watchdog_holds(&holds);
        assert_eq!(f.len(), 2, "{f:?}");
        assert_eq!(f[0].kind, "stuck_unresponsive");
        assert!(
            f[0].detail.contains("did not answer 2 STATUS pings"),
            "{}",
            f[0].detail
        );
        assert_eq!(f[1].kind, "agent_restart_loop");
        let (c, path) = checker_with_log(dir.path());
        for x in &f {
            c.record_detected_since(x, true, 0, None);
        }
        let rows: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let row = |kind: &str| {
            rows.iter()
                .find(|r| r["extra"]["kind"] == kind)
                .unwrap_or_else(|| panic!("{kind}: {rows:?}"))
                .clone()
        };
        assert_eq!(row("agent_restart_loop")["extra"]["severity"], "high");
        assert!(
            row("stuck_unresponsive")["extra"]["detail"]
                .as_str()
                .unwrap()
                .contains("STATUS pings")
        );
        let now = crate::boot::degradation::snapshot();
        assert!(
            now.iter().any(
                |d| d.starts_with(RESTART_LOOP_DEGRADATION) && d.contains("3 stuck recoveries")
            ),
            "{now:?}"
        );
    }

    /// Named test (lot 359, the re-check 3 of #567, P3 e): the watchdog's
    /// record of a failed handle on the pinned maps is signed and a
    /// degradation of the agent's status — not only the watchdog's log line.
    #[test]
    fn a_watchdog_pin_handle_failure_is_a_signed_degradation() {
        // lot 370: the registry is read here — no test resets it meanwhile
        // (they reset it holding this lock; this read flaked in the gates)
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        use nn_proto::watchdog_hold as wh;
        let dir = tempfile::tempdir().unwrap();
        let holds = dir.path().join("holds");
        let rec = wh::HoldRecord {
            at: 1_800_000_000,
            agent_pid: 812,
            reason: wh::REASON_PIN_HANDLE_FAILED.to_string(),
            detail: "reinsert_new_agent_pid: opening pinned PROTECTED_PIDS: No such file".into(),
            unit_state: None,
        };
        std::fs::write(&holds, serde_json::to_string(&rec).unwrap() + "\n").unwrap();
        let f = watchdog_holds(&holds);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, PIN_HANDLE_FAILED);
        assert!(
            f[0].detail.contains("reinsert_new_agent_pid"),
            "{}",
            f[0].detail
        );
        let (c, path) = checker_with_log(dir.path());
        assert!(c.record_detected_since(&f[0], false, 0, None));
        let log = std::fs::read_to_string(&path).unwrap();
        assert!(log.contains(PIN_HANDLE_FAILED), "{log}");
        let now = crate::boot::degradation::snapshot();
        assert!(
            now.iter()
                .any(|d| d.starts_with(PIN_HANDLE_FAILED) && d.contains("reinsert_new_agent_pid")),
            "{now:?}"
        );
    }

    /// Lot 353 (named): the stuck marker names the SIGINT of the agent it
    /// names, fresh — read once (removed); another agent's, or a stale one,
    /// names nothing.
    #[test]
    fn the_stuck_marker_names_only_its_own_agent_s_fresh_stop() {
        use nn_proto::watchdog_hold as wh;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("watchdog.stuck");
        let write = |pid: u32, at: u64| {
            let r = wh::HoldRecord {
                at,
                agent_pid: pid,
                reason: wh::REASON_STUCK_UNRESPONSIVE.to_string(),
                detail: "the agent did not answer 2 STATUS pings in a row".to_string(),
                unit_state: None,
            };
            std::fs::write(&path, serde_json::to_string(&r).unwrap()).unwrap();
        };
        let now = 1_800_000_100;
        write(4242, now - 3);
        assert!(take_stuck_marker(&path, 4242, now).is_some_and(|d| d.contains("2 STATUS pings")));
        assert!(!path.exists(), "read once");
        assert_eq!(take_stuck_marker(&path, 4242, now), None, "none left");
        write(4243, now - 3);
        assert_eq!(take_stuck_marker(&path, 4242, now), None, "another agent's");
        write(4242, now - wh::STUCK_MARKER_MAX_AGE_SECS - 1);
        assert_eq!(take_stuck_marker(&path, 4242, now), None, "stale");
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(take_stuck_marker(&path, 4242, now), None);
    }

    #[test]
    fn watchdog_holds_become_findings() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("watchdog.hold");
        assert!(watchdog_holds(&path).is_empty());
        let rec = nn_proto::watchdog_hold::HoldRecord {
            at: 1_800_000_000,
            agent_pid: 4242,
            reason: "agent respawn failed".to_string(),
            detail: "start job for northnarrow-agent.service queued, but no agent within 30 s"
                .to_string(),
            unit_state: Some("ActiveState=failed SubState=failed Result=exit-code".to_string()),
        };
        let bare = nn_proto::watchdog_hold::HoldRecord {
            unit_state: None,
            ..rec.clone()
        };
        std::fs::write(
            &path,
            format!(
                "{}\n{}\nnot json\n",
                serde_json::to_string(&rec).unwrap(),
                serde_json::to_string(&bare).unwrap()
            ),
        )
        .unwrap();
        let f = watchdog_holds(&path);
        assert_eq!(f.len(), 3);
        assert!(f.iter().all(|x| x.kind == "watchdog_hold"));
        assert!(
            f[0].detail.contains("last agent pid 4242"),
            "{}",
            f[0].detail
        );
        assert!(
            f[0].detail.contains("queued, but no agent"),
            "{}",
            f[0].detail
        );
        assert!(
            f[0].detail.contains("[unit: ActiveState=failed"),
            "{}",
            f[0].detail
        );
        assert!(!f[1].detail.contains("[unit:"), "{}", f[1].detail);
        assert!(f[2].detail.contains("not json"), "{}", f[2].detail);
    }

    /// External audit WDG-007 / WDG-008: the supervision events the
    /// watchdog records next to its holds are signed under their own kind,
    /// not as a hold.
    #[test]
    fn watchdog_events_are_signed_under_their_own_kind() {
        use nn_proto::watchdog_hold::{
            HoldRecord, REASON_ADMIN_SOCKET_VANISHED, REASON_RESPAWN_ARGV_DEGRADED,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("watchdog.hold");
        let ev = |reason: &str, detail: &str| HoldRecord {
            at: 1_800_000_000,
            agent_pid: 77,
            reason: reason.to_string(),
            detail: detail.to_string(),
            unit_state: None,
        };
        let body = [
            ev(
                REASON_ADMIN_SOCKET_VANISHED,
                "/run/northnarrow/admin.sock: nothing that is the agent answers there",
            ),
            ev(
                REASON_RESPAWN_ARGV_DEGRADED,
                "respawns use the minimal argv",
            ),
        ]
        .iter()
        .map(|r| serde_json::to_string(r).unwrap() + "\n")
        .collect::<String>();
        std::fs::write(&path, body).unwrap();
        let f = watchdog_holds(&path);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].kind, "admin_socket_vanished");
        assert!(
            f[0].detail.contains("admin socket gone") && f[0].detail.contains("pid 77"),
            "{}",
            f[0].detail
        );
        assert_eq!(f[1].kind, "respawn_argv_degraded");
        assert!(
            !f[1].detail.contains("stopped respawning"),
            "{}",
            f[1].detail
        );
    }

    /// Lab PR 216: the supervisor's own failures are signed under their own
    /// kind; a hold's retries and its end stay `watchdog_hold`.
    #[test]
    fn the_supervisors_failures_are_their_own_kind() {
        use nn_proto::watchdog_hold as wh;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("watchdog.hold");
        let ev = |reason: &str| wh::HoldRecord {
            at: 1_800_000_000,
            agent_pid: 77,
            reason: reason.to_string(),
            detail: format!("detail of {reason}"),
            unit_state: None,
        };
        let reasons = [
            (wh::REASON_WATCHDOG_EXIT, "watchdog_exit"),
            (wh::REASON_WATCHDOG_FAILED, "watchdog_failed"),
            (wh::REASON_STUCK_RECOVERY_FAILED, "stuck_recovery_failed"),
            (wh::REASON_EVENT_LOOP_STALLED, "event_loop_stalled"),
            (wh::REASON_HOLD_RETRY, "watchdog_hold"),
            (wh::REASON_HOLD_ENDED, "watchdog_hold"),
            // Lot 273c: the watchdog's floor restorations, signed as the
            // agent's own
            (wh::REASON_LIMIT_FLOOR_RESTORED, "limit_floor_restored"),
            (
                wh::REASON_LIMIT_FLOOR_NOT_RESTORED,
                "limit_floor_not_restored",
            ),
            (wh::REASON_COPY_BEFORE_RESPAWN, "systemd_copy_below_floor"),
            // lot 353 (the review of #563, F1)
            (wh::REASON_SIGNED_RECORDS_FAILED, "signed_records_failed"),
            // lot 359 (the re-check 3 of #567, P3 e)
            (wh::REASON_PIN_HANDLE_FAILED, PIN_HANDLE_FAILED),
            // lot 374: a watchdog start that refused itself, a watchdog
            // without its witness — signed by the agent, the surviving role
            (wh::REASON_START_SELF_CHECK, WATCHDOG_START_REFUSED),
            (wh::REASON_WITNESS_UNAVAILABLE, WITNESS_UNAVAILABLE),
            // the review of #582 (F2 d): a respawn held, the host changed
            (wh::REASON_RESPAWN_HELD, WATCHDOG_RESPAWN_HELD),
            // lot 2.0: a stop the watchdog did not request
            (wh::REASON_UNREQUESTED_STOP, UNREQUESTED_STOP),
        ];
        let body = reasons
            .iter()
            .map(|(r, _)| serde_json::to_string(&ev(r)).unwrap() + "\n")
            .collect::<String>();
        std::fs::write(&path, body).unwrap();
        let f = watchdog_holds(&path);
        assert_eq!(f.len(), reasons.len());
        for (finding, (reason, kind)) in f.iter().zip(reasons) {
            assert_eq!(finding.kind, kind, "{reason}");
            assert!(
                finding.detail.contains(&format!("detail of {reason}"))
                    && finding.detail.contains("last agent pid 77"),
                "{}",
                finding.detail
            );
        }
        assert!(
            f[4].detail.contains("tried to start the agent again"),
            "{}",
            f[4].detail
        );
        // lot 374: both High
        for kind in [
            WATCHDOG_START_REFUSED,
            WITNESS_UNAVAILABLE,
            WATCHDOG_RESPAWN_HELD,
            // lot 2.0
            UNREQUESTED_STOP,
        ] {
            assert!(high_kind(kind), "{kind}");
        }
        let unrequested = f.iter().find(|x| x.kind == UNREQUESTED_STOP).unwrap();
        assert!(
            unrequested
                .detail
                .contains("stopped by a signal it did not request"),
            "{}",
            unrequested.detail
        );
        let refused = f.iter().find(|x| x.kind == WATCHDOG_START_REFUSED).unwrap();
        assert!(
            refused
                .detail
                .contains("refused itself before it took its role"),
            "{}",
            refused.detail
        );
    }

    /// Lot 374: what the surviving role signs of the other's vacancy and
    /// successor is High — a witness row, one of a key never certified, a
    /// broken chain, the watchdog's refused successor — and its bookkeeping
    /// (a key certified, a note, the watchdog's clean succession) is not.
    #[test]
    fn the_witness_records_are_high_and_its_bookkeeping_is_not() {
        use crate::witness as w;
        for kind in [
            w::WITNESS_ROW,
            w::WITNESS_UNCERTIFIED,
            w::WITNESS_BROKEN,
            w::WATCHDOG_SUCCESSOR_FOREIGN,
            // the re-check of #582 (N4)
            w::WATCHDOG_SUCCESSOR_UNCONFIRMED,
            WATCHDOG_START_REFUSED,
            WITNESS_UNAVAILABLE,
        ] {
            assert!(high_kind(kind), "{kind}");
        }
        for kind in [w::WITNESS_KEY, w::WITNESS_NOTE, w::WATCHDOG_SUCCESSION] {
            assert!(!high_kind(kind), "{kind}");
        }
    }

    /// External audit WDG-007: a finding another task reports between two
    /// rounds is one signed `integrity_drift`, like a round's.
    #[test]
    fn an_event_reported_between_rounds_is_signed() {
        let dir = tempfile::TempDir::new().unwrap();
        let (checker, log_path) = checker_with_log(dir.path());
        report_event(
            checker.audit_log.as_ref(),
            &Finding {
                kind: "admin_socket_removed",
                detail: "/run/northnarrow/admin.sock: removed".to_string(),
            },
        );
        assert_eq!(
            audit_ops(&log_path),
            [(AUDIT_OP.to_string(), "admin_socket_removed".to_string())]
        );
    }

    /// External audit ATP-001 / DEP-003: a COMBAT file is reported once it
    /// differs from the shipped content; the shipped content is not.
    #[test]
    fn combat_files_are_reported_when_changed() {
        let dir = tempfile::TempDir::new().unwrap();
        let v4 = dir.path().join("combat-rules.v4");
        std::fs::write(&v4, crate::anti_tamper::network_isolate::BUILTIN_RULES_V4).unwrap();
        assert!(config_overlays(dir.path()).is_empty());
        let mut tampered = crate::anti_tamper::network_isolate::BUILTIN_RULES_V4.to_string();
        tampered.push_str("*filter\n-I NORTHNARROW_COMBAT 1 -j ACCEPT\nCOMMIT\n");
        std::fs::write(&v4, tampered).unwrap();
        let f = config_overlays(dir.path());
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("combat-rules.v4"), "{}", f[0].detail);
    }

    #[test]
    fn jitter_stays_within_twenty_percent() {
        for _ in 0..200 {
            let d = jittered(Duration::from_secs(30)).as_millis();
            assert!((24_000..=36_000).contains(&d), "{d}");
        }
    }

    /// Lab PR 224: a weaker fan-out or snapshot value given as a flag is a
    /// weakening as the variable is; a stronger one, or another flag's
    /// value that looks like one, is not.
    /// Lot 297 (the lab, round r2): an argument or a variable that is not
    /// UTF-8 is read (lossy) beside the others, and a weakening flag or
    /// variable next to it is still found.
    #[test]
    fn arguments_and_variables_that_are_not_utf8_are_read() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let args = lossy_args([
            OsString::from("northnarrow-agent"),
            OsString::from("--ade-model"),
            OsString::from_vec(b"/m\xe8del".to_vec()),
            OsString::from("--net-scan-hosts=1000"),
        ]);
        assert_eq!(args[2], "/m\u{FFFD}del");
        assert_eq!(weakening_flags(&args).len(), 1, "{args:?}");
        let vars = lossy_vars([
            (
                OsString::from("LANG"),
                OsString::from_vec(b"x\xff".to_vec()),
            ),
            (
                OsString::from("NN_ANTI_TAMPER_ALLOW_DEGRADED"),
                OsString::from("1"),
            ),
        ]);
        assert_eq!(vars[0].1, "x\u{FFFD}");
        assert_eq!(weakening_env(&vars).len(), 1, "{vars:?}");
    }

    #[test]
    fn weakening_flags_are_reported_like_the_variables() {
        let args: Vec<String> = [
            "northnarrow-agent",
            "--net-scan-hosts",
            "1000",
            "--net-brute-kill-connects=0",
            "--net-scan-pairs",
            "10",
            "--net-fanout-exempt",
            "nmap",
            "--pid-file",
            "--net-scan-hosts=5",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let d: Vec<String> = weakening_flags(&args)
            .into_iter()
            .map(|f| {
                assert_eq!(f.kind, "weakening_flag");
                f.detail
            })
            .collect();
        assert_eq!(
            d,
            vec![
                "--net-scan-hosts=1000",
                "--net-brute-kill-connects=0",
                "--net-fanout-exempt=nmap"
            ]
        );
        // Every flag stands for a variable the environment check knows.
        for (_, env) in WEAKENING_FLAGS {
            assert!(WEAKENING_ENV.iter().any(|(n, _)| n == env), "{env}");
        }
    }

    /// Lot 370 (F10-5): a weakening variable the service manager's
    /// environment gave (`systemctl set-environment`, no key) and the unit
    /// does not set is the one ignored; the unit's own (a signed window) and
    /// a non-weakening value are not. On main every such variable was
    /// honoured at the next start (an OOM kill's respawn), recorded only.
    #[test]
    fn a_weakening_variable_from_the_service_manager_is_ignored() {
        let own = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        let lines = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let env = own(&[
            ("NN_BPF_DEFENSE_OBSERVE", "1"),
            ("NN_OVERLAY_ALLOW_UNSIGNED", "1"),
            ("PATH", "/usr/bin"),
        ]);
        let manager = lines(&[
            "LANG=C.UTF-8",
            "NN_BPF_DEFENSE_OBSERVE=1",
            "NN_OVERLAY_ALLOW_UNSIGNED=1",
        ]);
        // both from the manager, the unit sets neither
        assert_eq!(
            from_the_manager(&env, &manager, &lines(&["PATH=/usr/bin"])),
            vec!["NN_BPF_DEFENSE_OBSERVE", "NN_OVERLAY_ALLOW_UNSIGNED"]
        );
        // the unit's own: kept (and reported as before)
        assert_eq!(
            from_the_manager(&env, &manager, &lines(&["NN_OVERLAY_ALLOW_UNSIGNED=1"])),
            vec!["NN_BPF_DEFENSE_OBSERVE"]
        );
        // not in the manager's environment (a manual start's): not this
        assert!(from_the_manager(&env, &lines(&["LANG=C"]), &[]).is_empty());
        // a value that does not weaken: nothing
        let off = own(&[("NN_BPF_DEFENSE_OBSERVE", "0")]);
        assert!(from_the_manager(&off, &lines(&["NN_BPF_DEFENSE_OBSERVE=0"]), &[]).is_empty());
    }

    #[test]
    fn weakening_env_matches_names_and_values() {
        let vars = vec![
            ("NN_BPF_DEFENSE_OBSERVE".to_string(), "1".to_string()),
            ("NN_TELEMETRY_PROBE_SECS".to_string(), "60".to_string()),
            (
                "NN_ANTI_TAMPER_ALLOW_DEGRADED".to_string(),
                "yes".to_string(),
            ),
            ("PATH".to_string(), "/usr/bin".to_string()),
        ];
        let f = weakening_env(&vars);
        let d: Vec<&str> = f.iter().map(|x| x.detail.as_str()).collect();
        assert_eq!(
            d,
            vec![
                "NN_ANTI_TAMPER_ALLOW_DEGRADED=yes",
                "NN_BPF_DEFENSE_OBSERVE=1"
            ]
        );
    }

    /// Review of #652 (P2): a removed advisor variable is signed High, by
    /// name only, and weakens nothing.
    #[test]
    fn a_removed_advisor_variable_is_signed_high_by_name() {
        let vars = vec![
            ("NN_ADE_ALLOW_MOCK".to_string(), "1".to_string()),
            ("NN_ADE_ENFORCE".to_string(), "secret-value".to_string()),
            ("NN_DETECT_ONLY".to_string(), "0".to_string()),
        ];
        let f = removed_setting_env(&vars);
        let details: Vec<&str> = f.iter().map(|f| f.detail.as_str()).collect();
        assert_eq!(details, ["NN_ADE_ALLOW_MOCK", "NN_ADE_ENFORCE"]);
        assert!(f.iter().all(|f| f.kind == REMOVED_SETTING_ENV_KIND));
        assert!(high_kind(REMOVED_SETTING_ENV_KIND));
        assert!(removed_setting_env(&[("NN_X".to_string(), "1".to_string())]).is_empty());
        assert!(weakening_env(&vars).is_empty());
    }

    #[test]
    fn a_removed_advisor_variable_is_signed_once_with_severity_high() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = checker_with_log(dir.path());
        for f in removed_setting_env(&[("NN_ADE_ALLOW_MOCK".to_string(), "1".to_string())]) {
            c.report_once(f.clone(), true);
            c.report_once(f, true);
        }
        assert_eq!(
            audit_ops(&path),
            vec![(AUDIT_OP.to_string(), REMOVED_SETTING_ENV_KIND.to_string())]
        );
        let log = std::fs::read_to_string(&path).unwrap();
        assert!(log.contains("NN_ADE_ALLOW_MOCK"), "named");
        assert!(log.contains("\"high\""), "severity high");
    }

    #[test]
    fn weakening_env_matches_what_the_consumers_honour() {
        // External audit MAIN-008: `yes` / `true` switch detect-only on, so
        // they are reported like `1`; `no` does not, so it is not.
        let pairs = [
            ("NN_DETECT_ONLY", "yes", true),
            ("NN_DETECT_ONLY", "true", true),
            ("NN_DETECT_ONLY", "no", false),
            ("NORTHNARROW_DRY_RUN", "yes", true),
            // the probe is off with any spelling of 0, and a longer
            // interval than the default thins it out
            ("NN_TELEMETRY_PROBE_SECS", "00", true),
            ("NN_TELEMETRY_PROBE_SECS", " 0", true),
            ("NN_TELEMETRY_PROBE_SECS", "86400", true),
            ("NN_TELEMETRY_PROBE_SECS", "60", false),
            ("NN_TELEMETRY_PROBE_SECS", "30", false),
            // Wave 4 (lab PR 214): the removed advisor's variables weaken
            // nothing any more
            ("NN_ADE_ALLOW_MOCK", "1", false),
            ("NN_ADE_ENFORCE", "1", false),
            // MAIN-004: any rotation-cap override is reported
            ("NN_DETECTIONS_CAP_BYTES", "16384", true),
            ("NN_STATUS_EVENTS_CAP_BYTES", "1", true),
            ("NN_FIM_DRIFT_CAP_BYTES", "33554432", true),
        ];
        for (name, value, reported) in pairs {
            let f = weakening_env(&[(name.to_string(), value.to_string())]);
            assert_eq!(f.len() == 1, reported, "{name}={value}");
            if reported {
                assert_eq!(f[0].kind, "weakening_env");
                assert_eq!(f[0].detail, format!("{name}={value}"));
            }
        }
    }

    #[test]
    fn mountinfo_flags_bind_over_protected_and_foreign_bpffs() {
        let mi = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 24 0:25 / /sys/fs/bpf rw,nosuid shared:9 - bpf bpf rw
91 24 8:1 /tmp/fake /etc/northnarrow rw,relatime shared:1 - ext4 /dev/sda1 rw
92 24 0:40 / /mnt/nn-bpf2 rw,relatime shared:50 - bpf bpf rw
93 24 8:1 /tmp/x /usr/local/bin/northnarrow-agent rw shared:1 - ext4 /dev/sda1 rw
94 24 0:41 / /etc/systemd/system/northnarrow-agent.service rw shared:51 - tmpfs tmpfs rw
";
        let own = vec!["/usr/local/bin/northnarrow-agent".to_string()];
        let f = mount_findings(mi, &own);
        let kinds: Vec<(&str, &str)> = f.iter().map(|x| (x.kind, x.detail.as_str())).collect();
        assert_eq!(kinds.len(), 4, "{kinds:?}");
        assert!(
            kinds[0]
                .1
                .starts_with("/etc/northnarrow (ext4, source root /tmp/fake)")
        );
        assert_eq!(kinds[1], ("bpffs_mount", "/mnt/nn-bpf2"));
        assert_eq!(kinds[2].0, "mount_over_protected");
        assert!(
            kinds[3]
                .1
                .starts_with("/etc/systemd/system/northnarrow-agent.service")
        );
    }

    /// Lot 353 (named, pre-alpha Phase 3 X6): a FUSE mounted over the
    /// cgroup2 root — the one that held the agent's threads — is a
    /// `mount_over_protected` naming the mount, its file system and its
    /// source; so is one over `/proc` or `/sys`, and a file system not the
    /// kernel's below them.
    /// Named test (lot 359, the re-check 3 of #567, N4): the pin
    /// directory's lock — its self-bind on the bpffs at `/sys/fs/bpf` — is
    /// no mount over a protected path (its loss or change is its own High:
    /// `pin_lock_missing`, `pin_lock_changed`); a tmpfs, a bpffs root or
    /// another directory there, or a mount over the lock, still is.
    #[test]
    fn the_pin_directorys_lock_is_no_mount_over_protected() {
        let host = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
25 24 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
30 25 0:30 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:9 - bpf bpf rw,mode=700
";
        let lock = format!(
            "{host}90 30 0:30 /northnarrow /sys/fs/bpf/northnarrow rw,relatime unbindable - bpf bpf rw,mode=700\n"
        );
        assert!(
            mount_findings(&lock, &[]).is_empty(),
            "{:?}",
            mount_findings(&lock, &[])
        );
        for line in [
            "90 30 0:91 / /sys/fs/bpf/northnarrow rw - tmpfs tmpfs rw",
            "90 30 0:30 / /sys/fs/bpf/northnarrow rw - bpf bpf rw",
            "90 30 0:30 /other /sys/fs/bpf/northnarrow rw - bpf bpf rw",
        ] {
            let f = mount_findings(format!("{host}{line}\n"), &[]);
            assert_eq!(f.len(), 1, "{line}: {f:?}");
            assert_eq!(f[0].kind, "mount_over_protected", "{line}");
        }
        let over = format!("{lock}91 90 0:93 / /sys/fs/bpf/northnarrow rw - tmpfs tmpfs rw\n");
        let f = mount_findings(&over, &[]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].detail.contains("tmpfs"), "{}", f[0].detail);
        // the lock's own findings are High
        assert!(high_kind(crate::anti_tamper::pin_lock::MISSING));
        assert!(high_kind(crate::anti_tamper::pin_lock::CHANGED));
    }

    #[test]
    fn a_mount_over_the_kernel_s_views_is_a_mount_over_protected() {
        let host = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
25 24 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
26 24 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:3 - proc proc rw
27 25 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate
";
        assert!(mount_findings(host, &[]).is_empty(), "the stock views");
        let fuse = format!(
            "{host}900 27 0:91 / /sys/fs/cgroup rw,nosuid,nodev,relatime shared:500 - fuse.nnf03 nnf03 rw,user_id=0,group_id=0,allow_other\n"
        );
        let f = mount_findings(&fuse, &[]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mount_over_protected");
        assert_eq!(
            f[0].detail,
            "/sys/fs/cgroup (fuse.nnf03, source nnf03, source root /) over the kernel's view \
             /sys/fs/cgroup, which is cgroup2 or tmpfs: a reader of the host walks into it"
        );
        for (line, at) in [
            (
                "901 26 0:92 / /proc rw - fuse.x x rw",
                "/proc (fuse.x, source x",
            ),
            (
                "902 24 8:1 /srv/sys /sys rw - ext4 /dev/sda1 rw",
                "/sys (ext4, source /dev/sda1",
            ),
            (
                "903 26 0:93 / /proc/sys/kernel rw - tmpfs tmpfs rw",
                "/proc/sys/kernel (tmpfs, source tmpfs, source root /) below the kernel's view /proc",
            ),
            (
                "904 27 0:94 / /sys/fs/cgroup/system.slice rw - fuse.y y rw",
                "/sys/fs/cgroup/system.slice (fuse.y, source y, source root /) below the kernel's \
                 view /sys",
            ),
            (
                "905 26 8:1 /tmp/stat /proc/stat rw - ext4 /dev/sda1 rw",
                "/proc/stat (ext4, source /dev/sda1, source root /tmp/stat) below",
            ),
        ] {
            let f = mount_findings(format!("{host}{line}\n"), &[]);
            assert_eq!(f.len(), 1, "{line}: {f:?}");
            assert_eq!(f[0].kind, "mount_over_protected", "{line}");
            assert!(f[0].detail.starts_with(at), "{line}: {}", f[0].detail);
        }
    }

    /// Lot 353 (no false positive): the kernel's own mounts below the views
    /// on stock hosts — Ubuntu and Debian's securityfs, pstore, bpffs,
    /// debugfs, tracefs, fusectl, configfs, efivarfs, binfmt_misc behind
    /// systemd's autofs, an NFS server's nfsd, a hybrid host's tmpfs and v1
    /// controllers — and a container host's own mounts (Docker's overlays,
    /// its network namespaces, a kubelet's tmpfs: a container's cgroupfs
    /// and `/proc` masks are in its own namespace, not this table) are not
    /// drift.
    #[test]
    fn the_kernel_s_own_mounts_below_the_views_are_not_drift() {
        let host = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
25 24 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
26 24 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:3 - proc proc rw
28 25 0:7 / /sys/kernel/security rw,nosuid,nodev,noexec,relatime shared:5 - securityfs securityfs rw
29 25 0:27 / /sys/fs/cgroup ro,nosuid,nodev,noexec shared:6 - tmpfs tmpfs ro,mode=755
30 29 0:28 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime shared:7 - cgroup2 cgroup2 rw,nsdelegate
31 29 0:29 / /sys/fs/cgroup/systemd rw,nosuid,nodev,noexec,relatime shared:8 - cgroup cgroup rw,xattr,name=systemd
32 29 0:33 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:12 - cgroup cgroup rw,memory
33 25 0:30 / /sys/fs/pstore rw,nosuid,nodev,noexec,relatime shared:9 - pstore pstore rw
34 25 0:31 / /sys/firmware/efi/efivars rw,nosuid,nodev,noexec,relatime shared:10 - efivarfs efivarfs rw
35 25 0:32 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:11 - bpf bpf rw,mode=700
36 26 0:34 / /proc/sys/fs/binfmt_misc rw,relatime shared:13 - autofs systemd-1 rw,fd=29,pgrp=1,timeout=0,minproto=5,maxproto=5,direct
37 25 0:12 / /sys/kernel/debug rw,nosuid,nodev,noexec,relatime shared:14 - debugfs debugfs rw
38 25 0:13 / /sys/kernel/tracing rw,nosuid,nodev,noexec,relatime shared:15 - tracefs tracefs rw
39 25 0:35 / /sys/fs/fuse/connections rw,nosuid,nodev,noexec,relatime shared:16 - fusectl fusectl rw
40 25 0:36 / /sys/kernel/config rw,nosuid,nodev,noexec,relatime shared:17 - configfs configfs rw
41 36 0:37 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec,relatime shared:18 - binfmt_misc binfmt_misc rw
42 26 0:38 / /proc/fs/nfsd rw,relatime shared:19 - nfsd nfsd rw
50 24 0:40 / /var/lib/docker/overlay2/abc/merged rw,relatime shared:30 - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
51 24 0:4 net:[4026532300] /run/docker/netns/1a2b rw shared:31 - nsfs nsfs rw
52 24 0:41 / /var/lib/kubelet/pods/p/volumes/kubernetes.io~projected/t rw,relatime shared:32 - tmpfs tmpfs rw
53 24 0:42 / /var/lib/lxcfs rw,nosuid,nodev,relatime shared:33 - fuse.lxcfs lxcfs rw,user_id=0,group_id=0,allow_other
";
        assert!(
            mount_findings(host, &[]).is_empty(),
            "{:?}",
            mount_findings(host, &[])
        );
    }

    /// Lot 353 (the review of #563, F3, its probe's tables): at a kernel
    /// view's own point, a tmpfs stacked over the cgroup2 root, a cgroup2
    /// subtree bound over it and `/proc/sys` bound over `/proc` are each a
    /// High `mount_over_protected` (rc2 recorded none of them: the tmpfs
    /// was taken for a hybrid host's, the binds for the view); the view as
    /// mounted, a bind of it onto itself and a hybrid host's tmpfs at the
    /// bottom are not.
    #[test]
    fn a_mount_stacked_or_bound_over_a_view_point_is_recorded() {
        let base = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
25 24 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
26 24 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:3 - proc proc rw
27 25 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate
";
        assert!(mount_findings(base, &[]).is_empty());
        for (name, extra, said) in [
            (
                "tmpfs_stacked_over_cgroup2",
                "900 27 0:91 / /sys/fs/cgroup rw,nosuid,nodev,relatime shared:500 - tmpfs tmpfs rw\n",
                "stacked over the cgroup2",
            ),
            (
                "cgroup2_subtree_bind_over_root",
                "901 27 0:26 /user.slice /sys/fs/cgroup rw shared:501 - cgroup2 cgroup2 rw\n",
                "a directory of its file system bound over",
            ),
            (
                "proc_subdir_bind_over_proc",
                "903 26 0:23 /sys /proc rw shared:503 - proc proc rw\n",
                "a directory of its file system bound over",
            ),
        ] {
            let f = mount_findings(format!("{base}{extra}"), &[]);
            assert_eq!(f.len(), 1, "{name}: {f:?}");
            assert_eq!(f[0].kind, "mount_over_protected", "{name}");
            assert!(f[0].detail.contains(said), "{name}: {}", f[0].detail);
        }
        let self_bind = "905 27 0:26 / /sys/fs/cgroup ro shared:505 - cgroup2 cgroup2 rw\n";
        assert!(mount_findings(format!("{base}{self_bind}"), &[]).is_empty());
        let hybrid = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
25 24 0:22 / /sys rw,nosuid shared:2 - sysfs sysfs rw
26 24 0:23 / /proc rw,nosuid shared:3 - proc proc rw
30 25 0:27 / /sys/fs/cgroup ro shared:5 - tmpfs tmpfs ro,mode=755
31 30 0:28 / /sys/fs/cgroup/unified rw shared:6 - cgroup2 cgroup2 rw,nsdelegate
32 30 0:29 / /sys/fs/cgroup/memory rw shared:7 - cgroup cgroup rw,memory
";
        assert!(
            mount_findings(hybrid, &[]).is_empty(),
            "a hybrid host's own"
        );
    }

    /// Lot 353 (the review of #563, F3): a view the start refused to anchor
    /// (a tmpfs over a unified host's cgroup2 root, which a restart used to
    /// take for a cgroup v1 host, with no degradation) is a High
    /// `mount_over_protected` of every round, besides its degradation.
    #[test]
    fn a_view_the_start_refused_is_a_high_record() {
        let f = refused_views(vec![
            "/sys/fs/cgroup: not anchored at the start (/sys/fs/cgroup: a tmpfs, with no \
             cgroup2 hierarchy below it, on a host whose processes are in the cgroup2 hierarchy \
             alone) — its kernel state is not read"
                .to_string(),
        ]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "mount_over_protected");
        assert!(refused_views(Vec::new()).is_empty());
        let src = include_str!("self_integrity.rs");
        let code = &src[..src.find("#[cfg(test)]").unwrap()];
        let read = &code[code.find("fn read_mounts(").unwrap()..];
        assert!(
            read[..read.find("\n    }\n").unwrap()]
                .contains("refused_views(antitamper_bpf::kernel_roots::unanchored())"),
            "every round reports the refused views"
        );
        let high = &code[code.find("fn record_detected_since(").unwrap()..];
        assert!(high[..2000].contains("f.kind == \"mount_over_protected\""));
    }

    /// Named test (lot 367, pre-alpha Phase 3-bis F3b-6): the lock not in
    /// place is a degradation of the status, the same line kept once; a
    /// round that finds it in place withdraws it, and the start's own line
    /// of a lock it did not find; other degradations stay.
    #[test]
    fn a_pin_lock_not_in_place_is_in_the_status_until_it_is_in_place() {
        use crate::anti_tamper::pin_lock::StatusLine;
        use crate::boot::degradation;
        let _g = degradation::TEST_LOCK.lock();
        degradation::reset_for_tests();
        degradation::report("anti_tamper", "pin lock: missing at the start (x)");
        degradation::report("anti_tamper", "another hook absent");
        let line = "the lock of the pin directory is missing: …".to_string();
        show_pin_lock(StatusLine::NotInPlace(line.clone()));
        show_pin_lock(StatusLine::NotInPlace(line.clone()));
        let s = degradation::snapshot();
        assert_eq!(s.iter().filter(|l| l.contains(&line)).count(), 1, "{s:?}");
        assert!(s.contains(&format!("pin_lock: {line}")), "{s:?}");
        show_pin_lock(StatusLine::Unwatched);
        assert_eq!(degradation::snapshot(), s);
        show_pin_lock(StatusLine::InPlace);
        assert_eq!(
            degradation::snapshot(),
            vec!["anti_tamper: another hook absent".to_string()]
        );
        degradation::reset_for_tests();
        // the round shows it after each of its keeper's rounds
        let code = include_str!("self_integrity.rs");
        let read = &code[code.find("fn read_mounts(&mut self)").unwrap()..];
        let watched = &read[read.find("if self.pin_lock.watches(in_unit) {").unwrap()..];
        let keeper = watched.find("self.pin_lock.round(").unwrap();
        let shown = watched
            .find("show_pin_lock(self.pin_lock.status_line());")
            .unwrap();
        assert!(keeper < shown);
        assert!(shown < watched.find("out.extend(read_only_state());").unwrap());
    }

    /// Named test (the review of #569, F3 and F5): the round keeps the pin
    /// directory's lock through its keeper — watched as the keeper says for
    /// this agent's own unit (its cgroup), every attempt within one
    /// deadline (`REMAKE_DEADLINE`), a pause between two.
    #[test]
    fn the_round_keeps_the_pin_lock_through_its_keeper() {
        let src = include_str!("self_integrity.rs");
        let code = &src[..src.find("#[cfg(test)]").unwrap()];
        let read = &code[code.find("fn read_mounts(").unwrap()..];
        let read = &read[..read.find("\n    }\n").unwrap()];
        assert!(read.contains("let in_unit = own_cgroup().as_deref() == Some(AGENT_UNIT_CGROUP);"));
        assert!(read.contains("if self.pin_lock.watches(in_unit) {"));
        assert!(
            read.contains(
                "std::time::Instant::now() + crate::anti_tamper::pin_lock::REMAKE_DEADLINE"
            )
        );
        assert!(read.contains("crate::anti_tamper::pin_lock::remake(&root, until)"));
        assert!(read.contains("std::thread::sleep,"));
        assert!(
            !read.contains("pin_lock::established()"),
            "the start's lock alone"
        );
    }

    /// Lot 353 (the review of #563, F4, verified false positive): WSL2's
    /// init lays a tmpfs over `binfmt_misc`'s `status` (source root
    /// `/wsl/binfmt-status-lock`) at every boot of a supported platform —
    /// not a mount over the kernel's views in PID 1's table (rc2: a High
    /// at every start). The exemption is that mount, by its type, point,
    /// parent and source: a tmpfs or a FUSE over `/proc` or `/sys`
    /// themselves, the same tmpfs elsewhere or of another source, or in the
    /// agent's own namespace, still fire.
    #[test]
    fn wsl_s_binfmt_status_tmpfs_is_not_a_mount_over_a_view() {
        let wsl = "\
85 77 8:32 / / rw,relatime shared:9 - ext4 /dev/sdc rw,discard,errors=remount-ro,data=ordered
81 85 0:34 / /mnt/wsl rw,relatime shared:1 - tmpfs none rw
114 85 0:2 /init /init ro - rootfs rootfs rw
116 85 0:24 / /sys rw,nosuid,nodev,noexec,noatime shared:15 - sysfs sysfs rw
117 85 0:61 / /proc rw,nosuid,nodev,noexec,noatime shared:16 - proc proc rw
119 85 0:63 / /run rw,nosuid,nodev shared:18 - tmpfs none rw,mode=755
124 117 0:35 / /proc/sys/fs/binfmt_misc rw,relatime shared:22 - binfmt_misc binfmt_misc rw
125 116 0:25 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:23 - cgroup2 cgroup2 rw,nsdelegate
136 124 0:63 /wsl/binfmt-status-lock /proc/sys/fs/binfmt_misc/status rw,nosuid,nodev shared:18 - tmpfs none rw,mode=755
";
        WSL_FOR_TESTS.with(|w| w.set(Some(true)));
        assert_eq!(mount_findings(wsl, &[]), Vec::new(), "WSL's own mounts");
        for (extra, why) in [
            (
                "900 117 0:91 / /proc rw shared:500 - tmpfs none rw\n",
                "a tmpfs over /proc",
            ),
            (
                "901 116 0:92 / /sys rw shared:501 - fuse.x x rw\n",
                "a FUSE over /sys",
            ),
            (
                "902 117 0:93 /wsl/binfmt-status-lock /proc/sys/kernel/x rw shared:502 - tmpfs none rw\n",
                "the same tmpfs elsewhere",
            ),
            (
                "903 124 0:94 / /proc/sys/fs/binfmt_misc/status rw shared:503 - tmpfs none rw\n",
                "a tmpfs of another source over status",
            ),
            (
                "904 117 0:95 /wsl/x /proc/sys/fs/binfmt_misc/status rw shared:504 - tmpfs none rw\n",
                "over status, not below binfmt_misc",
            ),
        ] {
            assert!(
                !mount_findings(format!("{wsl}{extra}"), &[]).is_empty(),
                "{why}"
            );
        }
        // Lot 357 (the F4 identity, fixed): on WSL too, the lock only from
        // the host's /run, its own source — never by its path alone
        let without = wsl.replace(
            "136 124 0:63 /wsl/binfmt-status-lock /proc/sys/fs/binfmt_misc/status rw,nosuid,nodev shared:18 - tmpfs none rw,mode=755\n",
            "",
        );
        for (extra, why) in [
            (
                "936 124 0:96 /wsl/binfmt-status-lock /proc/sys/fs/binfmt_misc/status rw shared:506 - tmpfs none rw\n",
                "a root's own tmpfs with a /wsl/binfmt-status-lock of its own",
            ),
            (
                "937 124 0:63 /wsl/binfmt-status-lock /proc/sys/fs/binfmt_misc/status rw shared:18 - tmpfs tmpfs rw\n",
                "the right file under another source",
            ),
            (
                "938 124 0:63 /wsl/other /proc/sys/fs/binfmt_misc/status rw shared:18 - tmpfs none rw\n",
                "another file of /run",
            ),
        ] {
            assert!(
                !mount_findings(format!("{without}{extra}"), &[]).is_empty(),
                "{why}"
            );
        }
        // the agent's own namespace: no exemption
        let mounts = parse_mountinfo(wsl.as_bytes());
        assert_eq!(
            mounts_over_protected(&mounts, &[], &[], false).len(),
            1,
            "only PID 1's table"
        );
        WSL_FOR_TESTS.with(|w| w.set(None));
    }

    /// Lot 353 (re-check 1 of #563, N5): the exemption of WSL's tmpfs over
    /// `binfmt_misc`'s `status` holds on WSL's kernel only — on any other
    /// kernel, the same table (a root's own tmpfs, a directory of it named
    /// `/wsl/…`, bound there) is a mount below the view, High.
    #[test]
    fn the_wsl_exemption_holds_on_wsl_s_kernel_only() {
        let forged = "\
85 77 8:32 / / rw,relatime shared:9 - ext4 /dev/sda1 rw
116 85 0:24 / /sys rw,nosuid,nodev,noexec,noatime shared:15 - sysfs sysfs rw
117 85 0:61 / /proc rw,nosuid,nodev,noexec,noatime shared:16 - proc proc rw
124 117 0:35 / /proc/sys/fs/binfmt_misc rw,relatime shared:22 - binfmt_misc binfmt_misc rw
136 124 0:63 /wsl/x /proc/sys/fs/binfmt_misc/status rw,nosuid,nodev shared:18 - tmpfs tmpfs rw
";
        WSL_FOR_TESTS.with(|w| w.set(Some(false)));
        let f = mount_findings(forged, &[]);
        WSL_FOR_TESTS.with(|w| w.set(None));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mount_over_protected");
        assert!(
            f[0].detail.contains("/proc/sys/fs/binfmt_misc/status"),
            "{}",
            f[0].detail
        );
        // lot 357 (the F4 identity, fixed): on WSL's kernel, WSL's own lock
        // (the host's /run file, source `none`) is exempt — a root's own
        // tmpfs named `/wsl/…` is not, there either
        let wsl_own = "\
85 77 8:32 / / rw,relatime shared:9 - ext4 /dev/sda1 rw
116 85 0:24 / /sys rw,nosuid,nodev,noexec,noatime shared:15 - sysfs sysfs rw
117 85 0:61 / /proc rw,nosuid,nodev,noexec,noatime shared:16 - proc proc rw
119 85 0:63 / /run rw,nosuid,nodev shared:18 - tmpfs none rw,mode=755
124 117 0:35 / /proc/sys/fs/binfmt_misc rw,relatime shared:22 - binfmt_misc binfmt_misc rw
136 124 0:63 /wsl/binfmt-status-lock /proc/sys/fs/binfmt_misc/status rw,nosuid,nodev shared:18 - tmpfs none rw
";
        WSL_FOR_TESTS.with(|w| w.set(Some(true)));
        let own = mount_findings(wsl_own, &[]);
        let forged_on_wsl = mount_findings(forged, &[]);
        WSL_FOR_TESTS.with(|w| w.set(Some(false)));
        let own_elsewhere = mount_findings(wsl_own, &[]);
        WSL_FOR_TESTS.with(|w| w.set(None));
        assert!(own.is_empty(), "on WSL's kernel: {own:?}");
        assert_eq!(forged_on_wsl.len(), 1, "{forged_on_wsl:?}");
        assert_eq!(own_elsewhere.len(), 1, "{own_elsewhere:?}");
    }

    /// External audit NN-AUD-098: the tracefs a stock host mounts (and the
    /// debugfs automount) is not drift; a tmpfs over it, a file mounted
    /// over one `format`, or a tracefs subtree bound at the root is.
    #[test]
    fn mount_findings_flags_tmpfs_over_tracefs() {
        let mi = "\
24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
35 23 0:12 / /sys/kernel/tracing rw,nosuid,nodev,noexec,relatime shared:17 - tracefs tracefs rw
36 23 0:7 / /sys/kernel/debug rw,nosuid,nodev,noexec,relatime shared:18 - debugfs debugfs rw
37 36 0:12 / /sys/kernel/debug/tracing rw,nosuid,nodev,noexec,relatime shared:19 - tracefs tracefs rw
95 35 0:60 / /sys/kernel/tracing rw,relatime shared:60 - tmpfs tmpfs rw
96 35 0:61 /f /sys/kernel/tracing/events/sched/sched_process_exec/format rw shared:61 - tmpfs tmpfs rw
97 37 0:12 /instances/x /sys/kernel/debug/tracing rw shared:62 - tracefs tracefs rw
98 24 0:62 / /sys/kernel/tracing-not rw shared:63 - configfs configfs rw
";
        // lot 353: the sibling of the tracefs root is a kernel file system
        // here (an ext4 below /sys is a `mount_over_protected` of its own
        // now: `a_mount_over_the_kernel_s_views_is_a_mount_over_protected`)
        let f = mount_findings(mi, &[]);
        let kinds: Vec<(&str, &str)> = f.iter().map(|x| (x.kind, x.detail.as_str())).collect();
        assert_eq!(
            kinds,
            vec![
                (
                    "tracefs_mount",
                    "/sys/kernel/tracing (tmpfs, source root /)"
                ),
                (
                    "tracefs_mount",
                    "/sys/kernel/tracing/events/sched/sched_process_exec/format (tmpfs, source root /f)"
                ),
                (
                    "tracefs_mount",
                    "/sys/kernel/debug/tracing (tracefs, source root /instances/x)"
                ),
            ]
        );
    }

    /// A stock host's mounts (Ubuntu 24.04 / Debian 12 shape): `/`, a
    /// separate `/var`, `/run`, `/sys`, the bpffs.
    const HOST_MI: &str = "\
24 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
25 24 0:23 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
26 24 0:25 / /run rw,nosuid,nodev,noexec,relatime shared:2 - tmpfs tmpfs rw
27 24 8:3 / /var rw,relatime shared:3 - ext4 /dev/sda3 rw
30 25 0:30 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:9 - bpf bpf rw
";

    fn not_readable() -> std::io::Result<String> {
        Err(std::io::Error::from_raw_os_error(libc::EACCES))
    }

    fn round(primary: &str, watch: &mut MountWatch) -> Vec<(&'static str, String)> {
        mount_round(Ok(primary.to_string()), not_readable, &[], watch)
            .into_iter()
            .map(|f| (f.kind, f.detail))
            .collect()
    }

    /// Lot 389 (F2h-2): finalrd's `remount,exec /run` (rc14's ubuntu2204,
    /// reboot 4) is one finding, the attributes' own — never also "/run
    /// hides /run/northnarrow: mounted over" (the same mount, its options
    /// changed) — and is flagged as finalrd's shape for the round's
    /// judgement in PID 1's table only; a real mount over /run still is
    /// `mount_over_protected`, its attributes changed or not.
    #[test]
    fn a_remount_of_run_is_its_attributes_change_never_a_mount_over() {
        let own = ["/run/northnarrow/agent.pid".to_string()];
        let exec = HOST_MI.replace(
            "/run rw,nosuid,nodev,noexec,relatime",
            "/run rw,nosuid,nodev,relatime",
        );
        let mut w = MountWatch::default();
        assert!(mount_round(Ok(HOST_MI.to_string()), not_readable, &own, &mut w).is_empty());
        assert_eq!(w.run_made_exec, None);
        let f = mount_round(Ok(exec.clone()), not_readable, &own, &mut w);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mount_attrs_changed");
        assert!(
            f[0].detail.starts_with(
                "/run: options rw,nosuid,nodev,noexec,relatime → rw,nosuid,nodev,relatime"
            ),
            "{f:?}"
        );
        assert_eq!(w.run_made_exec.as_deref(), Some(f[0].detail.as_str()));
        // the next round without the change: the flag goes
        let _ = mount_round(Ok(HOST_MI.to_string()), not_readable, &own, &mut w);
        assert_eq!(w.run_made_exec, None);
        // more than exec: a finding, not finalrd's shape
        let suid = HOST_MI.replace(
            "/run rw,nosuid,nodev,noexec,relatime",
            "/run rw,nodev,relatime",
        );
        let f = mount_round(Ok(suid), not_readable, &own, &mut w);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(w.run_made_exec, None);
        // a tmpfs laid over /run: a mount over, whatever its options
        let mut w = MountWatch::default();
        let _ = mount_round(Ok(HOST_MI.to_string()), not_readable, &own, &mut w);
        let over = format!(
            "{exec}99 26 0:77 / /run rw,nosuid,nodev,relatime shared:50 - tmpfs tmpfs rw\n"
        );
        let f = mount_round(Ok(over), not_readable, &own, &mut w);
        assert!(
            f.iter()
                .any(|f| f.kind == "mount_over_protected"
                    && f.detail.contains("hides /run/northnarrow")),
            "{f:?}"
        );
        // the agent's own namespace: the same change is never finalrd's
        let mut w = MountWatch::default();
        let _ = mount_round_in(HOST_MI.as_bytes(), "agent", &own, &mut w, b"");
        let f = mount_round_in(exec.as_bytes(), "agent", &own, &mut w, b"");
        assert!(f.iter().any(|f| f.kind == "mount_attrs_changed"), "{f:?}");
        assert!(!f.iter().any(|f| f.kind == "mount_over_protected"), "{f:?}");
        assert_eq!(w.run_made_exec, None);
    }

    /// Lot 389 (F2h-2): the round signs finalrd's remount at the host's
    /// shutdown once as a note (`run_exec_at_shutdown`, `recorded`: never
    /// held) and takes it out of the round's degradations; the same change
    /// while the host runs — or a "shutdown" that ends without the host
    /// going down (then also the High `run_exec_without_shutdown`, the
    /// review of #597, P2-1), or one past the run's budget — is the High
    /// `mount_attrs_changed`, once signed never taken back by a later
    /// shutdown, and a second episode in the same shutdown (noexec back,
    /// then lost again) is judged against the run's first note's budget; a
    /// note that could not be signed leaves the High in the round.
    #[test]
    fn finalrds_remount_at_the_host_s_shutdown_is_a_note_and_otherwise_a_degradation() {
        use crate::shutdown_remount::{
            ExecRecord, FinalrdUnit, RUN_EXEC_KIND as KIND, RunExecFacts,
        };
        let own = ["/run/northnarrow/agent.pid".to_string()];
        let exec = HOST_MI.replace(
            "/run rw,nosuid,nodev,noexec,relatime",
            "/run rw,nosuid,nodev,relatime",
        );
        let rows = |audit: &Path| -> Vec<(String, String, String)> {
            std::fs::read_to_string(audit)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .filter(|v| v["op"] == AUDIT_OP)
                .map(|v| {
                    (
                        v["extra"]["kind"].as_str().unwrap_or("").to_string(),
                        v["result"].as_str().unwrap_or("").to_string(),
                        v["extra"]["severity"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        };
        let note = (KIND.to_string(), "recorded".to_string(), String::new());
        let high = (
            "mount_attrs_changed".to_string(),
            "detected".to_string(),
            "high".to_string(),
        );
        let not_come = (
            crate::shutdown_remount::NO_SHUTDOWN_KIND.to_string(),
            "detected".to_string(),
            "high".to_string(),
        );
        // one round at `now` (s, both clocks), the host going down or not
        // (systemd says `stopping`, or `running`); finalrd's stop started
        // at `stop` (s)
        let round =
            |c: &mut Checker, table: &str, now: u64, down: bool, stop: u64| -> Vec<Finding> {
                let mut f = mount_round(Ok(table.to_string()), not_readable, &own, &mut c.mounts);
                c.judge_run_exec_with(
                    &mut f,
                    now * 1_000_000,
                    false,
                    || Some(if down { "stopping" } else { "running" }.to_string()),
                    |unchanged_at_us, already_signed, noted_for| RunExecFacts {
                        host_stopping: down,
                        going_down: down.then(|| "reboot.target".to_string()),
                        unit: Some(FinalrdUnit {
                            fragment: crate::shutdown_remount::FRAGMENTS[0].into(),
                            dropins: Vec::new(),
                            exec_stop: vec![ExecRecord {
                                path: crate::shutdown_remount::BINARY.into(),
                                argv: vec![crate::shutdown_remount::BINARY.into()],
                                start_realtime_us: 1_795_000_000_000_000 + stop * 1_000_000,
                                start_monotonic_us: stop * 1_000_000,
                                pid: 3637,
                            }],
                        }),
                        files_packaged: true,
                        unchanged_at_us,
                        already_signed,
                        noted_for,
                    },
                );
                c.apply(f.clone(), now, false);
                f
            };
        // the baseline, then finalrd's remount in the host's shutdown
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, audit) = checker_with_log(dir.path());
        round(&mut checker, HOST_MI, 1_000, false, 0);
        let f = round(&mut checker, &exec, 1_030, true, 1_029);
        assert!(f.is_empty(), "{f:?}");
        assert_eq!(rows(&audit), vec![note.clone()]);
        assert!(checker.active.active.is_empty(), "no degradation held");
        // a round later in the same shutdown: nothing more
        round(&mut checker, &exec, 1_060, true, 1_029);
        assert_eq!(rows(&audit).len(), 1);
        // the "shutdown" did not come (the host runs on): the note's High
        // and the change's, then never a note again
        round(&mut checker, &exec, 1_090, false, 1_029);
        assert_eq!(
            rows(&audit),
            vec![note.clone(), not_come.clone(), high.clone()]
        );
        round(&mut checker, &exec, 1_120, true, 1_029);
        assert_eq!(rows(&audit).len(), 3, "still held, no note, no end");
        assert_eq!(checker.active.active.len(), 1);

        // the same change while the host runs: the High at once
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, audit) = checker_with_log(dir.path());
        round(&mut checker, HOST_MI, 1_000, false, 0);
        round(&mut checker, &exec, 1_030, false, 1_029);
        assert_eq!(rows(&audit), vec![high.clone()]);

        // a stop of finalrd from before the last round that read /run
        // unchanged: the High
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, audit) = checker_with_log(dir.path());
        round(&mut checker, HOST_MI, 1_000, false, 0);
        round(&mut checker, &exec, 1_030, true, 990);
        assert_eq!(rows(&audit), vec![high.clone()]);

        // a second episode in the same shutdown (noexec put back, then lost
        // again): within the run's budget a note, past it the High — the
        // budget is the run's first note's, and the note's shutdown not
        // come by then is its own High
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, audit) = checker_with_log(dir.path());
        round(&mut checker, HOST_MI, 1_000, false, 0);
        round(&mut checker, &exec, 1_030, true, 1_029);
        round(&mut checker, HOST_MI, 1_060, true, 1_029);
        round(&mut checker, &exec, 1_090, true, 1_089);
        assert_eq!(rows(&audit).iter().filter(|r| **r == note).count(), 2);
        round(&mut checker, HOST_MI, 1_120, true, 1_089);
        assert_eq!(rows(&audit).len(), 2, "still going down, within the bound");
        round(
            &mut checker,
            &exec,
            1_030 + crate::shutdown_remount::NOTE_MAX_SECS + 1,
            true,
            1_030 + crate::shutdown_remount::NOTE_MAX_SECS,
        );
        assert_eq!(
            rows(&audit)[2..],
            [not_come.clone(), high.clone()],
            "{:?}",
            rows(&audit)
        );

        // a shutdown that lasts past the budget: the High (and the note's)
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, audit) = checker_with_log(dir.path());
        round(&mut checker, HOST_MI, 1_000, false, 0);
        round(&mut checker, &exec, 1_030, true, 1_029);
        round(
            &mut checker,
            &exec,
            1_030 + crate::shutdown_remount::NOTE_MAX_SECS + 1,
            true,
            1_029,
        );
        assert_eq!(
            rows(&audit),
            vec![note.clone(), not_come.clone(), high.clone()]
        );

        // a note that could not be signed (no audit log): the High stays in
        // the round
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, _) = checker_with_log(dir.path());
        checker.audit_log = None;
        round(&mut checker, HOST_MI, 1_000, false, 0);
        let f = round(&mut checker, &exec, 1_030, true, 1_029);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mount_attrs_changed");
    }

    /// The review of #597 (P2-1): root makes the note's facts true without
    /// the host going down — a reboot cancelled or held, finalrd's stop in
    /// it — and puts `noexec` back on `/run` before the next round: the
    /// note is not the only trace. A later round where systemd says the
    /// host runs again, or past the bound while it still says `stopping`
    /// or does not answer, signs the High `run_exec_without_shutdown` once,
    /// naming the noted change; the run notes no more. A shutdown that
    /// comes (the agent ends) leaves the note alone; one not signed is
    /// tried again at the next round.
    #[test]
    fn a_remount_noted_as_the_shutdown_whose_host_did_not_shut_down_is_the_high() {
        use crate::shutdown_remount::{
            ExecRecord, FinalrdUnit, NO_SHUTDOWN_KIND, NOTE_MAX_SECS, RUN_EXEC_KIND, RunExecFacts,
        };
        let own = ["/run/northnarrow/agent.pid".to_string()];
        let exec = HOST_MI.replace(
            "/run rw,nosuid,nodev,noexec,relatime",
            "/run rw,nosuid,nodev,relatime",
        );
        let rows = |audit: &Path| -> Vec<(String, String, String, String)> {
            std::fs::read_to_string(audit)
                .unwrap_or_default()
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .filter(|v| v["op"] == AUDIT_OP)
                .map(|v| {
                    let x = |k: &str| v["extra"][k].as_str().unwrap_or("").to_string();
                    (
                        x("kind"),
                        v["result"].as_str().unwrap_or("").to_string(),
                        x("severity"),
                        x("detail"),
                    )
                })
                .collect()
        };
        let kinds =
            |audit: &Path| -> Vec<String> { rows(audit).into_iter().map(|r| r.0).collect() };
        // one round at `now` (s): systemd's `state` (None: no answer), the
        // facts of a shutdown when it says `stopping`, finalrd's stop then
        // run a second before the round (by hand, or in the held reboot)
        let round = |c: &mut Checker, table: &str, now: u64, state: Option<&str>| {
            let down = state == Some("stopping");
            let mut f = mount_round(Ok(table.to_string()), not_readable, &own, &mut c.mounts);
            c.judge_run_exec_with(
                &mut f,
                now * 1_000_000,
                false,
                || state.map(String::from),
                |unchanged_at_us, already_signed, noted_for| RunExecFacts {
                    host_stopping: down,
                    going_down: down.then(|| "reboot.target".to_string()),
                    unit: Some(FinalrdUnit {
                        fragment: crate::shutdown_remount::FRAGMENTS[0].into(),
                        dropins: Vec::new(),
                        exec_stop: vec![ExecRecord {
                            path: crate::shutdown_remount::BINARY.into(),
                            argv: vec![crate::shutdown_remount::BINARY.into()],
                            start_realtime_us: 1_795_000_000_000_000,
                            start_monotonic_us: (now - 1) * 1_000_000,
                            pid: 3637,
                        }],
                    }),
                    files_packaged: true,
                    unchanged_at_us,
                    already_signed,
                    noted_for,
                },
            );
            c.apply(f, now, false);
        };
        let stopping = Some("stopping");
        // the reboot cancelled, /run put back before the next round: the
        // host runs again — the High, at once
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, audit) = checker_with_log(dir.path());
        round(&mut checker, HOST_MI, 1_000, Some("running"));
        round(&mut checker, &exec, 1_030, stopping);
        assert_eq!(kinds(&audit), [RUN_EXEC_KIND]);
        round(&mut checker, HOST_MI, 1_060, Some("running"));
        let r = rows(&audit);
        assert_eq!(kinds(&audit), [RUN_EXEC_KIND, NO_SHUTDOWN_KIND], "{r:?}");
        let (_, result, severity, detail) = &r[1];
        assert_eq!((result.as_str(), severity.as_str()), ("detected", "high"));
        assert!(
            detail.starts_with("/run: options") && detail.contains("did not shut down"),
            "{detail}"
        );
        assert!(
            detail.contains("systemd says running 30 s after the note"),
            "{detail}"
        );
        assert!(
            checker.active.active.is_empty(),
            "a one-shot event, no state"
        );
        // signed once; a later "shutdown" in the run is noted no more
        round(&mut checker, HOST_MI, 1_090, Some("degraded"));
        round(&mut checker, &exec, 1_120, stopping);
        assert_eq!(
            kinds(&audit),
            [RUN_EXEC_KIND, NO_SHUTDOWN_KIND, "mount_attrs_changed"]
        );

        // the reboot held (systemd still says stopping) or systemd silent:
        // within the bound nothing, past it the High
        for held in [stopping, None] {
            let dir = tempfile::tempdir().unwrap();
            let (mut checker, audit) = checker_with_log(dir.path());
            round(&mut checker, HOST_MI, 1_000, Some("running"));
            round(&mut checker, &exec, 1_030, stopping);
            round(&mut checker, HOST_MI, 1_060, held);
            round(&mut checker, HOST_MI, 1_030 + NOTE_MAX_SECS, held);
            assert_eq!(kinds(&audit), [RUN_EXEC_KIND], "{held:?}");
            round(&mut checker, HOST_MI, 1_030 + NOTE_MAX_SECS + 1, held);
            let r = rows(&audit);
            assert_eq!(kinds(&audit), [RUN_EXEC_KIND, NO_SHUTDOWN_KIND], "{held:?}");
            assert!(r[1].3.contains("still runs 121 s after the note"), "{r:?}");
        }

        // a shutdown that comes: a round still in it, then the agent ends
        // in it — the note alone
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, audit) = checker_with_log(dir.path());
        round(&mut checker, HOST_MI, 1_000, Some("running"));
        round(&mut checker, &exec, 1_030, stopping);
        round(&mut checker, &exec, 1_045, stopping);
        assert_eq!(kinds(&audit), [RUN_EXEC_KIND]);

        // the High not signed (the audit log gone): tried again
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, audit) = checker_with_log(dir.path());
        round(&mut checker, HOST_MI, 1_000, Some("running"));
        round(&mut checker, &exec, 1_030, stopping);
        let log = checker.audit_log.take();
        round(&mut checker, HOST_MI, 1_060, Some("running"));
        assert!(checker.run_exec.awaiting.is_some() && !checker.run_exec.not_come);
        checker.audit_log = log;
        round(&mut checker, HOST_MI, 1_090, Some("running"));
        assert_eq!(kinds(&audit), [RUN_EXEC_KIND, NO_SHUTDOWN_KIND]);

        // the round asks systemd itself (its state, over PID 1's private
        // socket) and the host's facts
        let code = include_str!("self_integrity.rs");
        let judge = &code[code.find("fn judge_run_exec(").unwrap()
            ..code.find("fn judge_run_exec_with(").unwrap()];
        assert!(
            judge.contains("crate::shutdown_remount::system_state,")
                && judge.contains("crate::shutdown_remount::read_facts,"),
            "{judge}"
        );
    }

    /// External audit EVD-014: neither mountinfo readable is a finding,
    /// not a round that silently checks no mount.
    #[test]
    fn mount_round_reports_unreadable_mountinfo() {
        let mut w = MountWatch::default();
        let f = mount_round(not_readable(), not_readable, &[], &mut w);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mountinfo_unreadable");
        assert!(f[0].detail.contains("/proc/1/mountinfo"), "{f:?}");
        assert!(f[0].detail.contains("/proc/self/mountinfo"), "{f:?}");
    }

    /// Both readable: the host's view, and the same findings as before.
    #[test]
    fn mount_round_on_the_host_view_is_unchanged() {
        let mi = format!(
            "{HOST_MI}91 24 8:2 /tmp/fake /etc/northnarrow rw,relatime shared:1 - ext4 /dev/sda2 rw\n"
        );
        let mut w = MountWatch::default();
        let f = mount_round(Ok(mi.clone()), || Ok(String::new()), &[], &mut w);
        assert_eq!(f, mount_findings(&mi, &[]));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mount_over_protected");
    }

    /// The host's view unreadable: the agent's own namespace, where the
    /// unit's `ReadWritePaths=` binds are not findings and a bind over a
    /// protected directory still is.
    #[test]
    fn mount_round_falls_back_to_the_agents_own_namespace() {
        let own = "\
400 380 8:2 / / ro,relatime shared:200 master:1 - ext4 /dev/sda2 rw
401 400 0:25 / /run rw,nosuid,nodev shared:201 master:2 - tmpfs tmpfs rw
402 400 8:3 / /var ro,relatime shared:202 master:3 - ext4 /dev/sda3 rw
403 401 0:25 /northnarrow /run/northnarrow rw,nosuid,nodev shared:203 master:2 - tmpfs tmpfs rw
404 402 8:3 /lib/northnarrow /var/lib/northnarrow rw,relatime shared:204 master:3 - ext4 /dev/sda3 rw
405 400 8:2 /etc/northnarrow /etc/northnarrow rw,relatime shared:205 master:1 - ext4 /dev/sda2 rw
406 405 0:61 / /etc/northnarrow rw,relatime shared:206 master:60 - tmpfs tmpfs rw
407 400 8:2 /etc/systemd/system/northnarrow-agent.service.d /etc/systemd/system/northnarrow-agent.service.d rw,relatime shared:207 master:1 - ext4 /dev/sda2 rw
";
        // lot 273d: the unit's second ReadWritePaths= line (our drop-in
        // directories, 407) is the unit's bind too
        let mut w = MountWatch::default();
        let f = mount_round(not_readable(), || Ok(own.to_string()), &[], &mut w);
        assert_eq!(
            f,
            vec![Finding {
                kind: "mount_over_protected",
                detail: "/etc/northnarrow (tmpfs, source root /)".to_string(),
            }]
        );
        // The same lines read as the host's view: the binds are reported.
        assert_eq!(mount_findings(own, &[]).len(), 5);
    }

    /// The review of #567 (F2): the agent's own namespace (its unit's
    /// `ProtectSystem=strict`) and the watchdog's are watched every round,
    /// besides PID 1's — a FUSE or a tmpfs laid there, where the agent and
    /// the watchdog read their paths, is a finding naming that namespace;
    /// the unit's own binds and what the host's table shows too (the host
    /// round's finding) are not.
    #[test]
    fn a_mount_in_the_agents_or_the_watchdogs_own_namespace_is_reported() {
        let own = "\
400 380 8:2 / / ro,relatime shared:200 master:1 - ext4 /dev/sda2 rw
401 400 0:25 / /run rw,nosuid,nodev shared:201 master:2 - tmpfs tmpfs rw
402 400 8:3 / /var ro,relatime shared:202 master:3 - ext4 /dev/sda3 rw
403 401 0:25 /northnarrow /run/northnarrow rw,nosuid,nodev shared:203 master:2 - tmpfs tmpfs rw
404 402 8:3 /lib/northnarrow /var/lib/northnarrow rw,relatime shared:204 master:3 - ext4 /dev/sda3 rw
405 400 8:2 /etc/northnarrow /etc/northnarrow rw,relatime shared:205 master:1 - ext4 /dev/sda2 rw
";
        let mut w = MountWatch::default();
        assert!(
            mount_round_in(own.as_bytes(), "agent", &[], &mut w, HOST_MI.as_bytes()).is_empty()
        );
        // root enters the namespace (a child of the agent's, setns) and
        // lays a FUSE over the config directory
        let fused = format!("{own}410 405 0:70 / /etc/northnarrow rw - fuse.x x rw\n");
        let f = mount_round_in(fused.as_bytes(), "agent", &[], &mut w, HOST_MI.as_bytes());
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mount_over_protected");
        assert!(
            f[0].detail
                .starts_with("in the agent's own mount namespace: /etc/northnarrow (fuse.x"),
            "{f:?}"
        );
        // a mount the host's table shows too is the host round's
        let host = format!("{HOST_MI}31 26 0:71 / /run/northnarrow rw - tmpfs tmpfs rw\n");
        let both = format!("{own}411 403 0:71 / /run/northnarrow rw - tmpfs tmpfs rw\n");
        let mut w = MountWatch::default();
        assert!(mount_round_in(own.as_bytes(), "agent", &[], &mut w, host.as_bytes()).is_empty());
        assert!(
            mount_round_in(both.as_bytes(), "agent", &[], &mut w, host.as_bytes()).is_empty(),
            "propagated from the host"
        );
        // the watchdog's: its unit's own binds (ReadWritePaths=/run/northnarrow)
        let wd = "\
500 480 8:2 / / ro,relatime shared:300 master:1 - ext4 /dev/sda2 rw
501 500 0:25 / /run rw,nosuid,nodev shared:301 master:2 - tmpfs tmpfs rw
502 501 0:25 /northnarrow /run/northnarrow rw,nosuid,nodev shared:302 master:2 - tmpfs tmpfs rw
";
        let mut w = MountWatch::default();
        assert!(
            mount_round_in(wd.as_bytes(), "watchdog", &[], &mut w, HOST_MI.as_bytes()).is_empty()
        );
        let over = format!("{wd}510 502 0:72 / /run/northnarrow rw - tmpfs tmpfs rw\n");
        let f = mount_round_in(over.as_bytes(), "watchdog", &[], &mut w, HOST_MI.as_bytes());
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(
            f[0].detail
                .starts_with("in the watchdog's mount namespace: /run/northnarrow (tmpfs"),
            "{f:?}"
        );
    }

    /// The brainstorm's 3rd point: at the first read, a mount already
    /// there over a directory above the agent's paths (an fstab tmpfs over
    /// /var/lib) is `mount_not_canonical`, High; the host's own layout is
    /// not; a later round does not repeat it.
    #[test]
    fn a_mount_made_before_the_agent_started_is_signed_at_the_first_read() {
        let points = crate::anti_tamper::mount_guard::protected_points(None, &|_| true);
        let mut w = MountWatch::auditing(points.clone());
        assert!(round(HOST_MI, &mut w).is_empty());
        let fstab = format!("{HOST_MI}40 27 0:80 / /var/lib rw - tmpfs tmpfs rw\n");
        let mut w = MountWatch::auditing(points);
        let f = round(&fstab, &mut w);
        assert!(
            f.iter()
                .any(|(k, d)| *k == "mount_not_canonical" && d.contains("/var/lib (tmpfs")),
            "{f:?}"
        );
        assert!(high_kind("mount_not_canonical"));
        assert!(high_kind("state_fs_read_only"));
        assert!(
            !round(&fstab, &mut w)
                .iter()
                .any(|(k, _)| *k == "mount_not_canonical"),
            "once, at the first read"
        );
    }

    /// External audit EVD-014 (lab PR 180): a mount laid after the start
    /// over a directory above a watched path hides it; the mounts crossed
    /// since the start and unrelated mounts are not drift.
    #[test]
    fn a_mount_over_a_directory_above_the_agents_paths_is_reported() {
        let mut w = MountWatch::default();
        assert!(round(HOST_MI, &mut w).is_empty(), "the baseline");
        // Unrelated mounts after the start: a login, a container, a snap.
        let busy = format!(
            "{HOST_MI}\
60 26 0:70 / /run/user/1000 rw shared:80 - tmpfs tmpfs rw
61 27 0:71 / /var/lib/docker/overlay2/abc/merged rw shared:81 - overlay overlay rw
62 24 7:1 / /snap/core22/1380 ro shared:82 - squashfs /dev/loop1 ro
"
        );
        assert!(round(&busy, &mut w).is_empty());
        // A tmpfs over /var/lib hides the state directory.
        let tmpfs = format!("{busy}90 27 0:90 / /var/lib rw shared:90 - tmpfs tmpfs rw\n");
        assert_eq!(
            round(&tmpfs, &mut w),
            vec![(
                "mount_over_protected",
                "/var/lib (tmpfs, source root /) hides /var/lib/northnarrow: mounted over a \
                 directory above them after the agent started"
                    .to_string()
            )]
        );
        // Gone again: nothing (the round's set clears the finding).
        assert!(round(&busy, &mut w).is_empty());
        // A bind over /etc hides the configuration and the unit files.
        let etc = format!("{HOST_MI}91 24 8:2 /srv/etc /etc rw shared:1 - ext4 /dev/sda2 rw\n");
        let f = round(&etc, &mut w);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].1.starts_with("/etc (ext4, source root /srv/etc) hides /etc/northnarrow, /etc/systemd/system/northnarrow-agent.service, /etc/systemd/system/northnarrow-watchdog.service"), "{f:?}");
        // A bind of /var/lib onto itself (the first step of a read-only
        // remount) changes how the path resolves too.
        let selfbind =
            format!("{HOST_MI}92 27 8:3 /lib /var/lib rw shared:3 - ext4 /dev/sda3 rw\n");
        let f = round(&selfbind, &mut w);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(
            f[0].1
                .starts_with("/var/lib (ext4, source root /lib) hides /var/lib/northnarrow")
        );
    }

    /// A second bpffs stacked on /sys/fs/bpf hides the pins; the canonical
    /// one alone was never drift and still is not.
    #[test]
    fn a_bpffs_stacked_on_the_canonical_root_is_reported() {
        let mut w = MountWatch::default();
        assert!(round(HOST_MI, &mut w).is_empty());
        let stacked = format!("{HOST_MI}93 30 0:94 / /sys/fs/bpf rw shared:94 - bpf bpf rw\n");
        assert!(
            mount_findings(&stacked, &[]).is_empty(),
            "invisible to the prefix check"
        );
        let f = round(&stacked, &mut w);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].0, "mount_over_protected");
        assert!(
            f[0].1
                .starts_with("/sys/fs/bpf (bpf, source root /) hides /sys/fs/bpf/northnarrow")
        );
    }

    /// A mount the agent's paths resolved through at the start that is
    /// gone (a lazy unmount of a separate /var) is reported too.
    #[test]
    fn a_mount_gone_from_under_the_agents_paths_is_reported() {
        let mut w = MountWatch::default();
        assert!(round(HOST_MI, &mut w).is_empty());
        let without_var: String = HOST_MI
            .lines()
            .filter(|l| !l.contains(" /var "))
            .map(|l| format!("{l}\n"))
            .collect();
        let f = round(&without_var, &mut w);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].0, "protected_mount_gone");
        assert!(
            f[0].1.starts_with(
                "/var (ext4, source root /) is no longer mounted: /var/lib/northnarrow"
            )
        );
    }

    /// The agent's binaries are watched too: a mount over their directory.
    #[test]
    fn a_mount_over_the_binaries_directory_is_reported() {
        let own = vec!["/usr/local/bin/northnarrow-agent".to_string()];
        let mut w = MountWatch::default();
        assert!(mount_round(Ok(HOST_MI.to_string()), not_readable, &own, &mut w).is_empty());
        let mi = format!("{HOST_MI}94 24 0:95 / /usr/local/bin rw shared:95 - tmpfs tmpfs rw\n");
        assert!(
            mount_findings(&mi, &own).is_empty(),
            "invisible to the exact-file check"
        );
        let f = mount_round(Ok(mi), not_readable, &own, &mut w);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(
            f[0].detail
                .contains("hides /usr/local/bin/northnarrow-agent"),
            "{f:?}"
        );
    }

    /// A read without a root mount is no baseline: the next good read is.
    #[test]
    fn an_odd_first_read_is_not_a_baseline() {
        let mut w = MountWatch::default();
        assert!(round("garbage\n", &mut w).is_empty());
        assert!(
            round(HOST_MI, &mut w).is_empty(),
            "the baseline, not \"/ hides …\""
        );
        let tmpfs = format!("{HOST_MI}90 27 0:90 / /var/lib rw shared:90 - tmpfs tmpfs rw\n");
        assert_eq!(round(&tmpfs, &mut w).len(), 1);
    }

    /// A mount on the protected path itself stays one finding (the prefix
    /// check's), not two.
    #[test]
    fn a_mount_on_the_protected_path_is_reported_once() {
        let mut w = MountWatch::default();
        assert!(round(HOST_MI, &mut w).is_empty());
        let mi = format!("{HOST_MI}95 24 0:96 / /etc/northnarrow rw shared:96 - tmpfs tmpfs rw\n");
        assert_eq!(
            round(&mi, &mut w),
            vec![(
                "mount_over_protected",
                "/etc/northnarrow (tmpfs, source root /)".to_string()
            )]
        );
    }

    /// Lab PR 265 (the review of #468 R1, R3): the watcher reads the table
    /// byte by byte as the start does — a bind over `/etc/northnarrow` from
    /// a directory named with U+00A0 is reported (the split on Unicode
    /// spaces read its mount point as `/x`), a mount elsewhere on a name
    /// that is not UTF-8 is read (it made the round's table unreadable), and
    /// the unit's sandbox is judged by the start's self-bind rule: a bind of
    /// the root filesystem's `/lib/northnarrow` over `/var/lib/northnarrow`
    /// (the string suffix rule's look-alike: the mount point ends with the
    /// root) is not the unit's.
    #[test]
    fn the_watcher_reads_the_table_as_bytes_and_by_component() {
        let mut mi = b"29 1 252:1 / / rw - ext4 /dev/vda1 rw\n".to_vec();
        mi.extend_from_slice(
            b"500 29 252:1 /tmp/fake\xc2\xa0/x /etc/northnarrow rw - ext4 /dev/vda1 rw\n",
        );
        mi.extend_from_slice(b"501 29 0:90 / /home/u/x\xff rw - fuse.sshfs u\xff rw\n");
        let f = mount_findings(&mi, &[]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mount_over_protected");
        assert!(f[0].detail.starts_with("/etc/northnarrow (ext4"), "{f:?}");
        let mut w = MountWatch::default();
        let r = mount_round(Ok(mi.clone()), || Ok(Vec::new()), &[], &mut w);
        assert!(r.iter().all(|f| f.kind != "mountinfo_unreadable"), "{r:?}");
        let own = "29 1 252:1 / / rw - ext4 /dev/vda1 rw
566 29 252:1 /etc/northnarrow /etc/northnarrow rw - ext4 /dev/vda1 rw
567 29 252:1 /lib/northnarrow /var/lib/northnarrow rw - ext4 /dev/vda1 rw
";
        let m = parse_mountinfo(own.as_bytes());
        let sandbox = vec![
            "/etc/northnarrow".to_string(),
            "/var/lib/northnarrow".to_string(),
        ];
        assert!(is_unit_sandbox(&m[1], &m, &sandbox));
        assert!(!is_unit_sandbox(&m[2], &m, &sandbox));
    }

    /// The re-review of #468 (W1): a line not in the kernel's shape over a
    /// protected path — a root that is no path — is a
    /// `mount_over_protected`, in a round too; one elsewhere is nothing.
    /// Lot 369: the example was an nsfs bound over `agent.sig.key` (its
    /// root `net:[…]`); an nsfs row is now a mount of the table (docker's
    /// `/run/docker/netns/<id>`), so the malformed line here has a relative
    /// root on ext4 — and the nsfs over `agent.sig.key` is reported as the
    /// mount it is, its namespace named (below).
    #[test]
    fn a_malformed_line_over_a_protected_path_is_reported() {
        let base = "29 1 252:1 / / rw - ext4 /dev/vda1 rw\n";
        let over = format!(
            "{base}600 29 252:1 relative /etc/northnarrow/agent.sig.key rw - ext4 /dev/vda1 rw\n"
        );
        let f = mount_findings(&over, &[]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mount_over_protected");
        assert!(
            f[0].detail
                .starts_with("/etc/northnarrow/agent.sig.key (line 2 of the mount table"),
            "{f:?}"
        );
        let mut w = MountWatch::default();
        let r = mount_round(Ok(over.into_bytes()), || Ok(Vec::new()), &[], &mut w);
        assert!(
            r.iter()
                .any(|f| f.kind == "mount_over_protected" && f.detail.contains("line 2")),
            "{r:?}"
        );
        let elsewhere =
            format!("{base}600 29 252:1 relative /run/netns/cni-1 rw - ext4 /dev/vda1 rw\n");
        assert!(mount_findings(&elsewhere, &[]).is_empty());
        // lot 369: an nsfs over a protected path is reported as a mount, an
        // nsfs elsewhere (`/run/netns`, a k8s node's) is nothing
        let nsfs = format!(
            "{base}600 29 0:4 net:[4026532] /etc/northnarrow/agent.sig.key rw - nsfs nsfs rw\n"
        );
        let f = mount_findings(&nsfs, &[]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "mount_over_protected");
        assert!(
            f[0].detail
                .starts_with("/etc/northnarrow/agent.sig.key (nsfs"),
            "{f:?}"
        );
        let nsfs_elsewhere =
            format!("{base}600 29 0:4 net:[4026532] /run/netns/cni-1 rw - nsfs nsfs rw\n");
        assert!(mount_findings(&nsfs_elsewhere, &[]).is_empty());
    }

    #[test]
    fn mount_chain_follows_stacking_and_skips_shadowed_mounts() {
        // /var/lib mounted on the root filesystem, then /var over it: the
        // first is out of reach.
        let mi = "\
24 1 8:2 / / rw - ext4 /dev/sda2 rw
50 24 8:4 / /var/lib rw - ext4 /dev/sda4 rw
51 24 8:3 / /var rw - ext4 /dev/sda3 rw
52 51 0:40 / /var rw - tmpfs tmpfs rw
";
        let m = parse_mountinfo(mi.as_bytes());
        let ids: Vec<u64> = mount_chain(&m, "/var/lib/northnarrow")
            .iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(ids, vec![24, 51, 52]);
        assert_eq!(mount_chain(&m, "/etc/northnarrow").len(), 1);
    }

    #[test]
    fn the_unit_sandbox_is_the_shipped_units_writable_paths() {
        let d = unit_sandbox_dirs(AGENT_UNIT);
        for p in [
            "/run/northnarrow",
            "/var/lib/northnarrow",
            "/etc/northnarrow",
        ] {
            assert!(d.iter().any(|x| x == p), "{p} not in {d:?}");
        }
    }

    #[test]
    fn overlays_are_listed_with_size_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("process-comm-allowlist.local"), "+evil\n").unwrap();
        std::fs::write(dir.path().join("process-comm-allowlist.v1"), "x").unwrap();
        let f = config_overlays(dir.path());
        assert_eq!(f.len(), 1);
        assert!(
            f[0].detail
                .contains("process-comm-allowlist.local (6 bytes, sha256 ")
        );
        std::fs::write(dir.path().join("process-comm-allowlist.local"), "+evil2\n").unwrap();
        assert_ne!(
            config_overlays(dir.path())[0],
            f[0],
            "a change is a new finding"
        );
    }

    /// External audit LLMR-013 (found in the lab): a FIFO planted at an
    /// overlay's name stopped this check in `open()`; it is reported, not
    /// waited on, and so is a link.
    #[test]
    fn a_fifo_or_a_link_at_an_overlay_name_is_reported_not_waited_on() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("mass-write-carveout.local");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path; mkfifo has no other preconditions.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "+x\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("fim-paths.local")).unwrap();
        let f = config_overlays(dir.path());
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().all(|x| x.detail.contains("(not read: ")), "{f:?}");
    }

    #[test]
    fn unit_shadows_report_a_second_copy_and_a_mask() {
        let hi = tempfile::tempdir().unwrap();
        let lo = tempfile::tempdir().unwrap();
        std::fs::write(lo.path().join("northnarrow-agent.service"), "[Service]\n").unwrap();
        // One copy: the normal case for either install layout.
        assert!(unit_shadows(&[hi.path(), lo.path()]).is_empty());
        // A higher-precedence copy shadows it.
        std::fs::write(hi.path().join("northnarrow-agent.service"), "[Service]\n").unwrap();
        let f = unit_shadows(&[hi.path(), lo.path()]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "unit_shadowed");
        assert!(
            f[0].detail.starts_with("northnarrow-agent.service: "),
            "{}",
            f[0].detail
        );
        // `systemctl mask` is a symlink to /dev/null: reported with its target.
        std::fs::remove_file(hi.path().join("northnarrow-agent.service")).unwrap();
        std::os::unix::fs::symlink("/dev/null", hi.path().join("northnarrow-agent.service"))
            .unwrap();
        let f = unit_shadows(&[hi.path(), lo.path()]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].detail.contains("-> /dev/null"), "{}", f[0].detail);
    }

    #[test]
    fn unit_shadows_count_one_directory_reached_twice_once() {
        // Merged /usr: /lib/systemd/system is a symlink to the vendor dir.
        let usr = tempfile::tempdir().unwrap();
        std::fs::write(
            usr.path().join("northnarrow-watchdog.service"),
            "[Service]\n",
        )
        .unwrap();
        let alias = tempfile::tempdir().unwrap();
        let lib = alias.path().join("lib-systemd-system");
        std::os::unix::fs::symlink(usr.path(), &lib).unwrap();
        assert!(unit_shadows(&[usr.path(), lib.as_path()]).is_empty());
    }

    #[test]
    fn dropins_skip_known_and_non_conf() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("northnarrow-agent.service.d");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("zz-tamper.conf"), "[Service]\n").unwrap();
        std::fs::write(d.join("README"), "x").unwrap();
        let s = dir.path().join("service.d");
        std::fs::create_dir_all(&s).unwrap();
        std::fs::write(s.join("all.conf"), "[Service]\n").unwrap();
        let f = unit_dropins(&[dir.path()]);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().all(|x| x.kind == "unit_dropin"));
    }

    /// External audit EVD-011 (lab PR 180): the drop-ins are read from
    /// every directory of the unit search path — `system.attached` and the
    /// generator directories included — and one directory reached by two
    /// spellings counts once.
    /// Lot 273c (the review of #492, C1): the slice-wide drop-in
    /// directories reach the units' slice: each drop-in there is an alert
    /// (the `unit_dropin` finding), its value judged apart
    /// (`crate::host_dropins`), the file left where it is.
    #[test]
    fn the_slice_wide_drop_ins_are_alerts_and_stay() {
        let root = tempfile::tempdir().unwrap();
        let mut files = Vec::new();
        // lot 273d: system.slice.d no longer reaches the units (their own
        // northnarrow.slice): not read
        for d in ["service.d", "slice.d", "system.slice.d"] {
            let dir = root.path().join(d);
            std::fs::create_dir_all(&dir).unwrap();
            let f = dir.join("50-host.conf");
            std::fs::write(&f, "[Slice]\nMemoryMax=4G\n").unwrap();
            files.push(f);
        }
        let f = unit_dropins(&[root.path()]);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().all(|x| x.kind == "unit_dropin"));
        assert!(f.iter().any(|x| x.detail.contains("/slice.d/50-host.conf")));
        assert!(!f.iter().any(|x| x.detail.contains("/system.slice.d/")));
        assert!(files.iter().all(|f| f.exists()));
    }

    #[test]
    fn dropins_are_read_from_every_directory_of_the_unit_search_path() {
        let root = tempfile::tempdir().unwrap();
        let roots = unit_roots(root.path());
        assert_eq!(roots.len(), UNIT_SEARCH_PATH.len());
        for (i, r) in roots.iter().enumerate() {
            let d = r.join(UNITS[i % 2].to_string() + ".d");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join(format!("zz{i}.conf")),
                "[Service]\nEnvironment=NNX180=1\n",
            )
            .unwrap();
        }
        let refs: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
        let f = unit_dropins(&refs);
        assert_eq!(f.len(), UNIT_SEARCH_PATH.len(), "{f:?}");
        for dir in [
            "/etc/systemd/system.attached/northnarrow-",
            "/run/systemd/system.attached/northnarrow-",
            "/run/systemd/generator/northnarrow-",
            "/run/systemd/generator.early/northnarrow-",
            "/run/systemd/generator.late/northnarrow-",
        ] {
            assert!(
                f.iter()
                    .any(|x| x.kind == "unit_dropin" && x.detail.contains(dir)),
                "{dir}: {f:?}"
            );
        }
        // A second spelling of one directory (merged /usr) adds nothing.
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&roots[5], &alias).unwrap();
        let mut twice = refs.clone();
        twice.push(alias.as_path());
        assert_eq!(unit_dropins(&twice).len(), UNIT_SEARCH_PATH.len());
    }

    /// The shipped Debian drop-in is still accepted where install.sh puts
    /// it, whatever else the search path holds.
    #[test]
    fn the_known_dropin_passes_under_the_full_search_path() {
        let content = KNOWN_DROPINS[0].1;
        let root = tempfile::tempdir().unwrap();
        let roots = unit_roots(root.path());
        let etc = root
            .path()
            .join("etc/systemd/system/northnarrow-agent.service.d");
        std::fs::create_dir_all(&etc).unwrap();
        let file = etc.join("10-debian-perf-paranoid.conf");
        std::fs::write(&file, content).unwrap();
        let shown = file.to_string_lossy().to_string();
        let known = [(shown.as_str(), content)];
        let refs: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
        assert!(unit_dropins_with(&refs, &known).is_empty());
        // The same file under system.attached is not the known one.
        let att = root
            .path()
            .join("etc/systemd/system.attached/northnarrow-agent.service.d");
        std::fs::create_dir_all(&att).unwrap();
        std::fs::write(att.join("10-debian-perf-paranoid.conf"), content).unwrap();
        let f = unit_dropins_with(&refs, &known);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].detail.contains("system.attached"), "{f:?}");
    }

    /// External audit DEP-002: install.sh's own drop-in is skipped only
    /// while it holds what install.sh wrote.
    #[test]
    fn the_known_dropin_is_judged_on_its_content() {
        let content = KNOWN_DROPINS[0].1;
        let root = tempfile::tempdir().unwrap();
        let d = root.path().join("northnarrow-agent.service.d");
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("10-debian-perf-paranoid.conf");
        std::fs::write(&file, content).unwrap();
        let shown = file.to_string_lossy().to_string();
        let known = [(shown.as_str(), content)];
        assert!(unit_dropins_with(&[root.path()], &known).is_empty());
        std::fs::write(&file, format!("{content}ExecStart=\nExecStart=/bin/true\n")).unwrap();
        let f = unit_dropins_with(&[root.path()], &known);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].detail.contains("10-debian-perf-paranoid.conf"));
    }

    fn finding(kind: &'static str, detail: &str) -> Finding {
        Finding {
            kind,
            detail: detail.to_string(),
        }
    }

    fn set(fs: &[&Finding]) -> HashSet<Finding> {
        fs.iter().map(|f| (*f).clone()).collect()
    }

    /// External audit NN-AUD-114: a drop-in reported, removed, then put
    /// back identically (same path and mtime) is reported again, and its
    /// removal is recorded. Before the fix the second occurrence was
    /// silent for the life of the process (`seen` was never cleared).
    #[test]
    fn a_finding_that_clears_and_reappears_is_reported_again() {
        let f = finding(
            "unit_dropin",
            "/etc/systemd/system/northnarrow-agent.service.d/zz.conf (mtime 1700000000)",
        );
        let mut a = ActiveSet::default();
        let t0 = 1_800_000_000;
        assert_eq!(
            a.update(set(&[&f]), t0),
            vec![Emit::Detected {
                f: f.clone(),
                reappeared: 0,
                since: None
            }]
        );
        // still there: nothing new
        assert!(a.update(set(&[&f]), t0 + 30).is_empty());
        // removed: recorded
        assert_eq!(
            a.update(HashSet::new(), t0 + 60),
            vec![Emit::Cleared {
                f: f.clone(),
                reappeared: 0
            }]
        );
        // back after the back-off window: reported again at once
        let t1 = t0 + REREPORT_SECS + 60;
        assert_eq!(
            a.update(set(&[&f]), t1),
            vec![Emit::Detected {
                f: f.clone(),
                reappeared: 0,
                since: None
            }]
        );
        // flapping inside the window: held back, counted, and reported
        // when the window ends if it is still there
        assert_eq!(
            a.update(HashSet::new(), t1 + 30),
            vec![Emit::Cleared {
                f: f.clone(),
                reappeared: 0
            }]
        );
        assert!(a.update(set(&[&f]), t1 + 60).is_empty());
        assert!(a.update(HashSet::new(), t1 + 90).is_empty());
        assert!(a.update(set(&[&f]), t1 + 120).is_empty());
        assert_eq!(
            a.update(set(&[&f]), t1 + REREPORT_SECS),
            vec![Emit::Detected {
                f: f.clone(),
                reappeared: 2,
                since: None
            }]
        );
        // held-back comebacks of a finding that is gone by the end of the
        // window are recorded when it is forgotten
        let t2 = t1 + REREPORT_SECS;
        a.update(HashSet::new(), t2 + 30);
        assert!(a.update(set(&[&f]), t2 + 60).is_empty());
        assert!(a.update(HashSet::new(), t2 + 90).is_empty());
        assert_eq!(
            a.update(HashSet::new(), t2 + REREPORT_SECS),
            vec![Emit::Cleared {
                f: f.clone(),
                reappeared: 1
            }]
        );
        assert!(a.history.is_empty(), "nothing kept for what is gone");
    }

    fn checker_with_log(dir: &Path) -> (Checker, PathBuf) {
        let key = crate::audit::AgentSigningKey::load_or_bootstrap(&dir.join("agent.key")).unwrap();
        let path = dir.join("audit.log");
        let log = AuditLog::open(&path, key, [0u8; 16]).unwrap();
        let checker = Checker {
            once: HashSet::new(),
            active: ActiveSet::default(),
            overlay_gate: None,
            limits: LimitWatch::default(),
            mounts: MountWatch::default(),
            own_mounts: MountWatch::default(),
            watchdog_mounts: (None, MountWatch::default()),
            pin_lock: Default::default(),
            watchdog_pidfile: dir.join("watchdog.pid"),
            own_files: Vec::new(),
            audit_log: Some(Arc::new(Mutex::new(log))),
            own_guard: None,
            run_exec: RunExecWatch::default(),
            signals: HostSignals::default(),
        };
        (checker, path)
    }

    /// Lot 353 (the review of #563, point 5): the watchdog's holds are
    /// never dropped — taken whole (renamed), removed only once every one
    /// of their records is signed: a round whose appends fail keeps them
    /// (and does not remember them as reported), the next signs them, once;
    /// a record the watchdog writes meanwhile goes to a fresh file, read at
    /// a later round (rc2 removed the file whatever the appends did).
    #[test]
    fn the_watchdog_s_holds_are_removed_only_once_signed() {
        use nn_proto::watchdog_hold as wh;
        let dir = tempfile::tempdir().unwrap();
        let (mut checker, audit) = checker_with_log(dir.path());
        let holds = dir.path().join("watchdog.hold");
        let taken = dir.path().join("watchdog.hold.taken");
        let rec = |reason: &str| {
            serde_json::to_string(&wh::HoldRecord {
                at: 1_800_000_000,
                agent_pid: 77,
                reason: reason.to_string(),
                detail: format!("detail of {reason}"),
                unit_state: None,
            })
            .unwrap()
                + "\n"
        };
        std::fs::write(&holds, rec(wh::REASON_FUSE_ABORTED)).unwrap();
        let round = |c: &mut Checker| {
            take_holds(&holds, |found| {
                let signed: Vec<bool> =
                    found.into_iter().map(|f| c.report_once(f, false)).collect();
                signed.iter().all(|s| *s)
            })
        };
        // the audit log's appends fail (its file a directory now)
        let _ = std::fs::remove_file(&audit);
        std::fs::create_dir(&audit).unwrap();
        round(&mut checker);
        assert!(taken.exists(), "kept for the next round");
        assert!(!holds.exists(), "taken whole");
        // the watchdog writes another meanwhile
        std::fs::write(&holds, rec(wh::REASON_SIGNED_RECORDS_FAILED)).unwrap();
        // the appends work again
        std::fs::remove_dir(&audit).unwrap();
        round(&mut checker);
        let kinds: Vec<String> = audit_ops(&audit).into_iter().map(|(_, k)| k).collect();
        assert_eq!(
            kinds.iter().filter(|k| *k == "fuse_aborted").count(),
            1,
            "{kinds:?}"
        );
        assert!(!taken.exists(), "removed once signed");
        assert!(holds.exists(), "the later record untouched");
        round(&mut checker);
        let kinds: Vec<String> = audit_ops(&audit).into_iter().map(|(_, k)| k).collect();
        assert_eq!(
            kinds.iter().filter(|k| *k == "fuse_aborted").count(),
            1,
            "once"
        );
        assert_eq!(
            kinds
                .iter()
                .filter(|k| *k == "signed_records_failed")
                .count(),
            1,
            "{kinds:?}"
        );
        assert!(!holds.exists() && !taken.exists(), "nothing left");
    }

    fn audit_ops(path: &Path) -> Vec<(String, String)> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                (
                    v["op"].as_str().unwrap().to_string(),
                    v["extra"]["kind"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect()
    }

    /// Lot 353 (named): a mount over the agent's paths or the kernel's
    /// views is signed High (pre-alpha R003 and X6), with the mount and its
    /// source in the record.
    #[test]
    fn a_mount_over_protected_is_signed_high() {
        let dir = tempfile::tempdir().unwrap();
        let (c, path) = checker_with_log(dir.path());
        let f = finding(
            "mount_over_protected",
            "/sys/fs/cgroup (fuse.nnf03, source nnf03, source root /) over the kernel's view",
        );
        c.record_detected_since(&f, false, 0, None);
        let row: serde_json::Value = serde_json::from_str(
            std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .last()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(row["op"], AUDIT_OP);
        assert_eq!(row["extra"]["kind"], "mount_over_protected");
        assert_eq!(row["extra"]["severity"], "high");
        assert!(
            row["extra"]["detail"]
                .as_str()
                .unwrap()
                .contains("source nnf03")
        );
    }

    /// External audit NN-AUD-114: an environment variable is a property of
    /// this process, not state a round recomputes: reported once, never
    /// "cleared" by a round that does not see it.
    #[test]
    fn weakening_env_is_reported_once_and_never_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = checker_with_log(dir.path());
        let env = weakening_env(&[("NN_DETECT_ONLY".to_string(), "1".to_string())]);
        assert_eq!(env.len(), 1);
        for f in env.iter().chain(env.iter()) {
            c.report_once(f.clone(), true);
        }
        let drop_in = finding("unit_dropin", "/x.conf (mtime 1)");
        c.apply(vec![drop_in.clone()], 1_000, true);
        c.apply(Vec::new(), 1_030, false);
        c.apply(Vec::new(), 1_060, false);
        assert_eq!(
            audit_ops(&path),
            vec![
                (AUDIT_OP.to_string(), "weakening_env".to_string()),
                (AUDIT_OP.to_string(), "unit_dropin".to_string()),
                (CLEARED_OP.to_string(), "unit_dropin".to_string()),
            ]
        );
    }

    /// Lot 2.6 (the S2 cross-check: a read-only remount signed as soon as
    /// the agent can write): a drift found while the audit log cannot be
    /// written is not taken as signed — the next round that can write signs
    /// it, once, with when it was found. Before, the round marked it
    /// reported whatever the append did, and it was never signed.
    #[test]
    fn a_drift_whose_row_could_not_be_written_is_signed_by_the_next_round_that_can() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = checker_with_log(dir.path());
        let ro = finding("state_fs_read_only", "/var/lib/northnarrow is read-only");
        // the appends fail (the log's file a directory now)
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir(&path).unwrap();
        c.apply(vec![ro.clone()], 1_000, false);
        c.apply(vec![ro.clone()], 1_030, false);
        std::fs::remove_dir(&path).unwrap();
        c.apply(vec![ro.clone()], 1_060, false);
        c.apply(vec![ro.clone()], 1_090, false);
        assert_eq!(
            audit_ops(&path),
            vec![(AUDIT_OP.to_string(), "state_fs_read_only".to_string())]
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"found_at\":1000"), "{text}");
        assert!(text.contains("\"signed_late\":true"), "{text}");
        c.apply(Vec::new(), 1_120, false);
        assert_eq!(audit_ops(&path).len(), 2, "its end recorded");
    }

    /// Lot 2.6: a drift that ended before any round could write its row is
    /// signed as found and ended at the first round that can.
    #[test]
    fn a_drift_that_ended_before_its_row_could_be_written_is_still_signed() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = checker_with_log(dir.path());
        let ro = finding("state_fs_read_only", "/etc/northnarrow is read-only");
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir(&path).unwrap();
        c.apply(vec![ro.clone()], 2_000, false);
        // it ended, and the log still cannot be written: kept
        c.apply(Vec::new(), 2_030, false);
        std::fs::remove_dir(&path).unwrap();
        c.apply(Vec::new(), 2_060, false);
        c.apply(Vec::new(), 2_090, false);
        assert_eq!(
            audit_ops(&path),
            vec![
                (AUDIT_OP.to_string(), "state_fs_read_only".to_string()),
                (CLEARED_OP.to_string(), "state_fs_read_only".to_string()),
            ]
        );
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("\"found_at\":2000")
        );
    }

    /// Lot 2.6 (the S2 cross-check): a read-only state directory is a line
    /// of `nn-admin status` while it holds — at once, whatever the audit log
    /// can do — and leaves it when it ends; the round reads it with its
    /// mounts.
    #[test]
    fn a_read_only_state_directory_is_shown_in_the_status_while_it_holds() {
        use crate::boot::degradation;
        let _g = degradation::TEST_LOCK.lock();
        degradation::reset_for_tests();
        let ro = finding("state_fs_read_only", "/var/lib/northnarrow is read-only");
        hold_degradation(READ_ONLY_DEGRADATION, std::slice::from_ref(&ro));
        hold_degradation(READ_ONLY_DEGRADATION, std::slice::from_ref(&ro));
        assert_eq!(
            degradation::snapshot(),
            vec![format!("{READ_ONLY_DEGRADATION}: {}", ro.detail)]
        );
        hold_degradation(READ_ONLY_DEGRADATION, &[]);
        assert!(degradation::snapshot().is_empty());
        degradation::reset_for_tests();
        let code = include_str!("self_integrity.rs");
        let at = code.find("fn read_mounts(").unwrap();
        let body = &code[at..at + code[at..].find("fn report_once(").unwrap()];
        assert!(body.contains(
            "let read_only = read_only_state();\n        hold_degradation(READ_ONLY_DEGRADATION, &read_only);"
        ));
    }

    /// Lot 2.6 (the S2 cross-check, C1): a directory of the agent's that
    /// resolves to another inode, or to none, than at its start is a High
    /// finding; one absent at the start is not watched.
    #[test]
    fn a_directory_of_the_agent_s_that_resolves_elsewhere_is_signed_high() {
        let base = vec![
            ("/etc/northnarrow".to_string(), Some((8, 100))),
            ("/var/lib/northnarrow".to_string(), Some((8, 200))),
            ("/usr/bin".to_string(), None),
        ];
        let same = |p: &str| match p {
            "/etc/northnarrow" => Some((8, 100)),
            "/var/lib/northnarrow" => Some((8, 200)),
            _ => Some((8, 9)),
        };
        assert!(moved_dirs(&base, &same).is_empty());
        let moved = |p: &str| match p {
            "/etc/northnarrow" => Some((8, 101)),
            _ => None,
        };
        let f = moved_dirs(&base, &moved);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().all(|f| f.kind == PATH_MOVED));
        assert!(f[0].detail.contains("8:101") && f[0].detail.contains("not 8:100"));
        assert!(f[1].detail.contains("no longer resolves"));
        assert!(high_kind(PATH_MOVED));
        let dirs = watched_dirs(&["/opt/nn/northnarrow-agent".to_string()]);
        for d in [
            CONFIG_DIR,
            "/var/lib/northnarrow",
            "/run/northnarrow",
            "/opt/nn",
        ] {
            assert!(dirs.iter().any(|x| x == d), "{d} in {dirs:?}");
        }
        assert!(dirs.iter().any(|x| x == "/etc/systemd/system"));
        assert!(
            dirs.iter().all(|d| !d.starts_with("/run/systemd")),
            "systemd's runtime directories are made again by systemd: {dirs:?}"
        );
    }

    /// Lot 2.6 (C1): a window's upgrade may replace what the agent's
    /// directories hold; a round inside a window judges none, and the first
    /// round after it takes a new baseline.
    #[test]
    fn a_window_takes_a_new_baseline_of_the_agent_s_directories() {
        let mut h = HostSignals {
            dirs: vec![("/nonexistent/nn-k26".to_string(), Some((1, 1)))],
            ..HostSignals::default()
        };
        let moved = |h: &mut HostSignals, window: bool| h.dirs_round(&[], window).len();
        assert_eq!(moved(&mut h, true), 0, "inside a window");
        assert_eq!(moved(&mut h, false), 0, "the first round after it");
        assert!(
            h.dirs.iter().all(|(d, _)| d != "/nonexistent/nn-k26"),
            "a new baseline"
        );
        let mut h = HostSignals {
            dirs: vec![("/nonexistent/nn-k26".to_string(), Some((1, 1)))],
            ..HostSignals::default()
        };
        assert_eq!(moved(&mut h, false), 1, "outside any window");
    }

    /// Lot 2.6 (J3): a file system near full is a finding, one full a High
    /// one; inodes count as well as bytes.
    #[test]
    fn a_state_file_system_near_full_or_full_is_signed() {
        assert_eq!(
            storage_finding("/var/lib/northnarrow", 1 << 30, 1 << 20),
            None
        );
        let low = storage_finding("/var/lib/northnarrow", 10 << 20, 1 << 20).unwrap();
        assert_eq!(low.kind, STORAGE_LOW);
        let inodes = storage_finding("/var/lib/northnarrow", 1 << 30, 500).unwrap();
        assert_eq!(inodes.kind, STORAGE_LOW);
        assert!(
            inodes.detail.contains("or 1024 inodes left"),
            "{}",
            inodes.detail
        );
        let full = storage_finding("/var/lib/northnarrow", 4096, 1 << 20).unwrap();
        assert_eq!(full.kind, STORAGE_FULL);
        assert!(high_kind(STORAGE_FULL) && !high_kind(STORAGE_LOW));
        const { assert!(STORAGE_FULL_BYTES < STORAGE_RESERVE_BYTES) };
        const { assert!(STORAGE_RESERVE_BYTES < STORAGE_FLOOR_BYTES) };
        assert_eq!(
            Path::new(STORAGE_RESERVE).parent(),
            Some(Path::new(crate::anti_tamper::filesystem::STATE_DIR))
        );
    }

    /// Lot 2.6 (J3): the reserve is made only where there is room, and
    /// released whole.
    #[test]
    fn the_storage_reserve_is_made_with_room_and_released_when_full() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path().join("storage.reserve");
        let np = &crate::chainlog::NoProtection;
        let un = &mut Unmade::default();
        assert!(
            !keep_reserve(&r, STORAGE_FLOOR_BYTES, np, un),
            "no room for it"
        );
        assert!(!r.exists());
        assert!(keep_reserve(&r, 1 << 40, np, un));
        assert_eq!(std::fs::metadata(&r).unwrap().len(), STORAGE_RESERVE_BYTES);
        assert!(keep_reserve(&r, 0, np, un), "kept, whatever the room now");
        assert!(release_reserve(&r, np));
        assert!(!r.exists());
        assert!(!release_reserve(&r, np), "nothing to release twice");
    }

    /// A state directory's protection that is `chattr +i` but in its dance:
    /// a directory the test cannot write (mode 0500) except inside
    /// `with_mutable_dir`, and a log of what was asked.
    struct ImmutableDir {
        dir: PathBuf,
        log: Mutex<Vec<String>>,
    }

    impl crate::chainlog::ProtectionManager for ImmutableDir {
        fn with_mutable_dir(
            &self,
            f: &mut dyn FnMut() -> anyhow::Result<()>,
        ) -> anyhow::Result<()> {
            use std::os::unix::fs::PermissionsExt;
            self.log.lock().push("lift".into());
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
            let r = f();
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o500))?;
            r
        }
        fn register_active(&self, path: &Path) -> anyhow::Result<()> {
            self.log.lock().push(format!(
                "register {}",
                path.file_name().unwrap().to_string_lossy()
            ));
            Ok(())
        }
        fn release(&self, path: &Path) -> anyhow::Result<()> {
            self.log.lock().push(format!(
                "release {}",
                path.file_name().unwrap().to_string_lossy()
            ));
            Ok(())
        }
    }

    /// Lot 2.6 (the lab, Ubuntu 22.04): the state directory is `chattr +i`
    /// — the round's own files there (the storage reserve, the kernel
    /// record) were never made (EPERM at every round). Each is made,
    /// replaced or removed inside the directory's dance, a new one
    /// protected, the inode it replaces or removes released first.
    #[test]
    fn the_round_s_own_files_are_made_and_removed_inside_the_state_directory_s_dance() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("state");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let prot = ImmutableDir {
            dir: dir.clone(),
            log: Mutex::new(Vec::new()),
        };
        let r = dir.join("storage.reserve");
        let un = &mut Unmade::default();
        assert!(keep_reserve(&r, 1 << 40, &prot, un));
        assert_eq!(std::fs::metadata(&r).unwrap().len(), STORAGE_RESERVE_BYTES);
        assert!(release_reserve(&r, &prot));
        assert!(!r.exists());
        let k = dir.join("last-boot-kernel");
        for body in ["b1 6.8.0-49-generic\n", "b2 6.8.0-50-generic\n"] {
            let mut write = || crate::anchored::replace_file(&k, body.as_bytes(), 0o600);
            assert!(make_state_file(&prot, &k, &mut write, un));
            assert_eq!(std::fs::read_to_string(&k).unwrap(), body);
        }
        assert_eq!(
            *prot.log.lock(),
            [
                "lift",
                "register storage.reserve",
                "release storage.reserve",
                "lift",
                "lift",
                "register last-boot-kernel",
                "release last-boot-kernel",
                "lift",
                "register last-boot-kernel",
            ]
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// Lot 2.6 (J3, the mini-hunt): a file system that counts no inodes
    /// (btrfs, a tmpfs without `nr_inodes`: `f_files` 0) is judged by its
    /// bytes alone — it was `storage_low` at every round — and one with no
    /// inode left is full: the agent's new files there fail.
    #[test]
    fn a_file_system_counting_no_inodes_is_not_low_and_one_out_of_inodes_is_full() {
        assert_eq!(inodes_left(0, 0), INODES_NOT_COUNTED);
        assert_eq!(inodes_left(1 << 20, 5000), 5000);
        let btrfs = inodes_left(0, 0);
        assert_eq!(
            storage_finding("/var/lib/northnarrow", 1 << 30, btrfs),
            None
        );
        let low = storage_finding("/var/lib/northnarrow", 10 << 20, btrfs).unwrap();
        assert_eq!(low.kind, STORAGE_LOW);
        assert!(low.detail.contains("uncounted inodes"), "{}", low.detail);
        let out = storage_finding("/var/lib/northnarrow", 1 << 30, 3).unwrap();
        assert_eq!(out.kind, STORAGE_FULL);
        assert!(out.detail.contains("no inode left"), "{}", out.detail);
        assert_eq!(
            storage_finding("/var/lib/northnarrow", 1 << 30, STORAGE_FULL_INODES)
                .unwrap()
                .kind,
            STORAGE_LOW
        );
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().to_str().unwrap().to_string();
        let reserve = dir.path().join("storage.reserve");
        let roomy = |_: &str| Some((1u64 << 40, 1u64 << 20, 7u64));
        storage_round_with(
            &[state.as_str()],
            &reserve,
            &roomy,
            &crate::chainlog::NoProtection,
            &mut Unmade::default(),
        );
        assert!(reserve.exists());
        let no_inode = |_: &str| Some((1u64 << 40, 0u64, 7u64));
        let f = storage_round_with(
            &[state.as_str()],
            &reserve,
            &no_inode,
            &crate::chainlog::NoProtection,
            &mut Unmade::default(),
        );
        assert_eq!(f[0].kind, STORAGE_FULL);
        assert!(
            f[0].detail.contains("not kept while it is full"),
            "{}",
            f[0].detail
        );
        assert!(!reserve.exists(), "its inode given back as well");
    }

    /// Lot 2.6 (the lab, alma9: `storage_low` signed and cleared at every
    /// round while the file system stayed near full): a condition whose
    /// numbers move while it holds is one finding — the room left, the
    /// inodes left, the file handles in use are not its text.
    #[test]
    fn a_condition_whose_numbers_move_while_it_holds_is_one_finding() {
        let d = "/var/lib/northnarrow";
        let low = storage_finding(d, 2 << 20, 6180).unwrap();
        assert_eq!(low.kind, STORAGE_LOW);
        assert_eq!(storage_finding(d, 3 << 20, 6060), Some(low.clone()));
        assert_eq!(storage_finding(d, 60 << 20, 6996), Some(low.clone()));
        assert_eq!(storage_finding(d, 1 << 30, 900), Some(low));
        let full = storage_finding(d, 4096, 6180).unwrap();
        assert_eq!(full.kind, STORAGE_FULL);
        assert_eq!(storage_finding(d, 0, 10), Some(full));
        let out = storage_finding(d, 1 << 30, 3).unwrap();
        assert_eq!(storage_finding(d, 1 << 30, 9), Some(out));
        let a = file_limit_findings("1504\t0\t8128", None, 0);
        let b = file_limit_findings("1536\t0\t8128", None, 0);
        assert_eq!(a.len(), 1);
        assert_eq!(a, b, "the handles in use are not the finding");
    }

    /// Lot 2.6 (J3): the round releases the reserve when the state's file
    /// system is full — the row says so — makes it again once there is
    /// room, and reads each file system once.
    #[test]
    fn the_round_releases_the_reserve_to_sign_a_full_state_file_system() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().to_str().unwrap().to_string();
        let reserve = dir.path().join("storage.reserve");
        let dirs = [state.as_str(), "/elsewhere-same-fs"];
        let roomy = |_: &str| Some((1u64 << 40, 1u64 << 20, 7u64));
        assert!(
            storage_round_with(
                &dirs,
                &reserve,
                &roomy,
                &crate::chainlog::NoProtection,
                &mut Unmade::default()
            )
            .is_empty()
        );
        assert!(reserve.exists(), "made with room");
        let full = |_: &str| Some((4096u64, 1u64 << 20, 7u64));
        let f = storage_round_with(
            &dirs,
            &reserve,
            &full,
            &crate::chainlog::NoProtection,
            &mut Unmade::default(),
        );
        assert_eq!(f.len(), 1, "one file system, read once: {f:?}");
        assert_eq!(f[0].kind, STORAGE_FULL);
        assert!(
            f[0].detail.contains("reserve there (8 MiB) is not kept"),
            "{}",
            f[0].detail
        );
        assert!(!reserve.exists());
        let again = storage_round_with(
            &dirs,
            &reserve,
            &full,
            &crate::chainlog::NoProtection,
            &mut Unmade::default(),
        );
        assert_eq!(
            again, f,
            "the same finding while it holds (nothing left to release)"
        );
        storage_round_with(
            &dirs,
            &reserve,
            &roomy,
            &crate::chainlog::NoProtection,
            &mut Unmade::default(),
        );
        assert!(reserve.exists(), "made again");
    }

    /// Lot 2.6 (I2): `fs.file-max` below the handles in use (with room) and
    /// `fs.nr_open` below the agent's own file limit are High findings.
    #[test]
    fn file_handle_limits_below_the_host_s_need_are_signed_high() {
        assert!(
            file_limit_findings("2048\t0\t9223372036854775807\n", Some(1 << 20), 524_288)
                .is_empty()
        );
        let f = file_limit_findings("40000\t0\t42000\n", Some(1 << 20), 524_288);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FILE_MAX_LOW);
        assert!(
            f[0].detail.starts_with("fs.file-max is 42000,"),
            "{}",
            f[0].detail
        );
        // the need: the handles in use plus a quarter and 1024 (51024 here)
        assert!(file_limit_findings("40000\t0\t51024\n", None, 0).is_empty());
        assert_eq!(file_limit_findings("40000\t0\t51023\n", None, 0).len(), 1);
        let f = file_limit_findings("100\t0\t4096\n", None, 524_288);
        assert_eq!(f[0].kind, FILE_MAX_LOW, "below the kernel's own floor");
        let f = file_limit_findings("100\t0\t1000000\n", Some(1024), 524_288);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, NR_OPEN_LOW);
        assert!(file_limit_findings("garbage", Some(1 << 20), 1024).is_empty());
        assert!(high_kind(FILE_MAX_LOW) && high_kind(NR_OPEN_LOW));
    }

    /// Lot 2.6 (A10): a hybrid or legacy cgroup host is signed.
    #[test]
    fn a_cgroup_tree_that_is_not_the_unified_one_is_signed() {
        const CGROUP2: i64 = 0x6367_7270;
        assert_eq!(cgroup_finding(Some(CGROUP2), false), None);
        assert_eq!(cgroup_finding(None, true), None);
        let hybrid = cgroup_finding(Some(TMPFS_MAGIC), true).unwrap();
        assert_eq!(hybrid.kind, CGROUP_NOT_UNIFIED);
        assert!(hybrid.detail.contains("hybrid"));
        assert!(
            cgroup_finding(Some(TMPFS_MAGIC), false)
                .unwrap()
                .detail
                .contains("legacy")
        );
    }

    /// Lot 2.6 (A10): a new boot on an older kernel than the last one is a
    /// High finding; the same boot (the agent restarted), the same or a
    /// newer kernel, or another flavour of the same release is not.
    #[test]
    fn a_boot_on_an_older_kernel_than_the_last_is_signed_high() {
        assert_eq!(release_numbers("6.8.0-49-generic"), vec![6, 8, 0, 49]);
        assert_eq!(release_numbers("5.15.0-1060-azure"), vec![5, 15, 0, 1060]);
        let last = "b1 6.8.0-49-generic\n";
        let f = older_kernel(last, "b2", "6.8.0-31-generic").unwrap();
        assert_eq!(f.kind, KERNEL_OLDER);
        assert!(f.detail.contains("6.8.0-31-generic") && f.detail.contains("6.8.0-49-generic"));
        assert!(older_kernel(last, "b2", "5.15.0-100-generic").is_some());
        assert_eq!(
            older_kernel(last, "b1", "5.15.0-100-generic"),
            None,
            "same boot"
        );
        assert_eq!(older_kernel(last, "b2", "6.8.0-49-lowlatency"), None);
        assert_eq!(older_kernel(last, "b2", "6.11.0-1-generic"), None);
        assert_eq!(older_kernel("", "b2", "6.8.0-1-generic"), None);
        assert!(high_kind(KERNEL_OLDER));
    }

    /// Lot 2.6 (the lab): a boot whose record could not be written is
    /// compared once — its finding handed on once — and recorded at a later
    /// round; the tries end after [`KERNEL_RECORD_TRIES`] rounds.
    #[test]
    fn the_kernel_record_is_tried_again_and_its_finding_handed_on_once() {
        let f = || {
            Some(Finding {
                kind: KERNEL_OLDER,
                detail: "older".into(),
            })
        };
        let mut s = HostSignals::default();
        assert!(s.kernel_compared(f(), false).is_some());
        assert!(!s.kernel_done, "tried again");
        assert!(s.kernel_compared(f(), false).is_none(), "handed on once");
        assert!(s.kernel_compared(f(), true).is_none());
        assert!(s.kernel_done);
        let mut s = HostSignals::default();
        for _ in 0..KERNEL_RECORD_TRIES {
            assert!(!s.kernel_done);
            s.kernel_compared(None, false);
        }
        assert!(s.kernel_done, "given up for the run");
    }

    /// Lot 2.6 (A10, the mini-hunt): the numbers of a release end at its
    /// first letter — an Enterprise Linux z-stream downgrade (611.5.1 after
    /// 611.8.1) is older, and a flavour's digits (arm64's `-64k`, Debian's
    /// `+deb13-amd64`) make no release older or newer.
    #[test]
    fn a_z_stream_kernel_downgrade_is_older_and_a_flavour_s_digits_are_not_a_version() {
        assert_eq!(
            release_numbers("5.14.0-611.5.1.el9_7.x86_64"),
            vec![5, 14, 0, 611, 5, 1]
        );
        assert_eq!(release_numbers("6.12.41+deb13-amd64"), vec![6, 12, 41]);
        assert_eq!(release_numbers("6.8.0-49-generic-64k"), vec![6, 8, 0, 49]);
        let el = "b1 5.14.0-611.8.1.el9_7.x86_64\n";
        assert!(older_kernel(el, "b2", "5.14.0-611.5.1.el9_7.x86_64").is_some());
        assert_eq!(older_kernel(el, "b2", "5.14.0-611.8.1.el9_7.x86_64"), None);
        let arm = "b1 6.8.0-49-generic-64k\n";
        assert_eq!(older_kernel(arm, "b2", "6.8.0-49-generic"), None);
        let deb = "b1 6.12.43+deb13-amd64\n";
        assert!(older_kernel(deb, "b2", "6.12.41+deb13-amd64").is_some());
        assert_eq!(older_kernel(deb, "b2", "6.12.43+deb13-cloud-amd64"), None);
    }

    /// Lot 2.6 (A10): a step of the wall clock against the boot clock past
    /// the threshold is signed, either way; the first reading and a slew are
    /// not.
    #[test]
    fn a_step_of_the_wall_clock_is_signed() {
        let s = 1_000_000_000i128;
        let mut c = ClockWatch::default();
        assert_eq!(
            c.step(1_800_000_000 * s, 100 * s),
            None,
            "the first reading"
        );
        assert_eq!(
            c.step(1_800_000_030 * s + 5_000_000, 130 * s),
            None,
            "a slew"
        );
        let f = c.step(1_800_003_660 * s, 160 * s).unwrap();
        assert_eq!(f.kind, CLOCK_JUMP);
        assert!(f.detail.contains("forward by 3599.995"), "{}", f.detail);
        let back = c.step(1_800_003_600 * s, 190 * s).unwrap();
        assert!(back.detail.contains("back by 90"), "{}", back.detail);
        // a suspend moves both clocks alike
        assert_eq!(c.step(1_800_090_000 * s, 86_590 * s), None);
    }

    /// The review of #668 (P2-1): the reserve released to sign a full state
    /// file system made room for the row only — its 8 MiB, read back at the
    /// next round, cleared `storage_full` with the disk still full (the lab's
    /// Ubuntu 24.04 rows: detected, then cleared and `storage_low` in the
    /// same round). While the reserve is not in place its room counts as
    /// used: the file system stays full, one finding, until it has room
    /// beyond the reserve; the reserve is made again only with room for it.
    #[test]
    fn a_released_reserve_does_not_clear_a_full_state_file_system() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().to_str().unwrap().to_string();
        let reserve = dir.path().join("storage.reserve");
        let dirs = [state.as_str()];
        let np = &crate::chainlog::NoProtection;
        let round = |bytes: u64| {
            let room = move |_: &str| Some((bytes, 1u64 << 20, 7u64));
            storage_round_with(&dirs, &reserve, &room, np, &mut Unmade::default())
        };
        assert!(round(1 << 40).is_empty());
        assert!(reserve.exists(), "made with room");
        let full = round(4096);
        assert_eq!(full.len(), 1, "{full:?}");
        assert_eq!(full[0].kind, STORAGE_FULL);
        assert!(!reserve.exists(), "released");
        // the next round reads the reserve's room back: still full
        assert_eq!(
            round(4096 + STORAGE_RESERVE_BYTES),
            full,
            "the released reserve's room is no room"
        );
        assert_eq!(round(STORAGE_RESERVE_BYTES + STORAGE_FULL_BYTES - 1), full);
        // room beyond the reserve: full no more, near full
        let low = round(STORAGE_RESERVE_BYTES + 2 * STORAGE_FULL_BYTES);
        assert_eq!(low.len(), 1, "{low:?}");
        assert_eq!(low[0].kind, STORAGE_LOW);
        assert!(!reserve.exists(), "no room to make it again yet");
        // a file system with the reserve in place is judged by its room
        assert!(round(1 << 40).is_empty());
        assert!(reserve.exists(), "made again");
        assert!(
            round(STORAGE_FLOOR_BYTES).is_empty(),
            "the reserve's room is kept"
        );
    }

    /// The review of #668 (P2-1): a refill of the state's file system after
    /// its `storage_full` cleared is signed at the next round — the back-off
    /// held it back for up to ten minutes, and the status, read from the
    /// signed rows, called a full file system fine. Other kinds still back
    /// off.
    #[test]
    fn a_refill_of_the_state_file_system_is_signed_at_the_next_round() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = checker_with_log(dir.path());
        let held: Vec<Finding> = [STORAGE_FULL, FILE_MAX_LOW, NR_OPEN_LOW, PATH_MOVED]
            .into_iter()
            .map(|k| finding(k, "found"))
            .collect();
        let other = finding("unit_dropin", "/x.conf (mtime 1)");
        let t0 = 1_800_000_000;
        let all = || {
            held.iter()
                .cloned()
                .chain([other.clone()])
                .collect::<Vec<_>>()
        };
        c.apply(all(), t0, false);
        c.apply(Vec::new(), t0 + 30, false);
        c.apply(all(), t0 + 60, false);
        let ops = audit_ops(&path);
        let of = |k: &str| {
            ops.iter()
                .filter(|(_, kind)| kind == k)
                .map(|(op, _)| op.as_str())
                .collect::<Vec<_>>()
        };
        for f in &held {
            assert_eq!(
                of(f.kind),
                vec![AUDIT_OP, CLEARED_OP, AUDIT_OP],
                "{}: {ops:?}",
                f.kind
            );
        }
        assert_eq!(
            of("unit_dropin"),
            vec![AUDIT_OP, CLEARED_OP],
            "held back: {ops:?}"
        );
    }

    /// The review of #668 (P2-3): the agent writes as uid 0, and ext2/3/4
    /// keep their reserved blocks for uid 0 — its room there is `f_bfree`.
    /// Judged by `f_bavail`, a user who filled the file system raised a false
    /// High `storage_full` (and took the agent's reserve). Elsewhere no
    /// block is kept for uid 0: `f_bavail`.
    #[test]
    fn the_agent_s_room_on_ext4_counts_the_blocks_kept_for_root() {
        const XFS: u64 = 0x5846_5342;
        // a user filled it: nothing left to users, 5% left to root
        let (bfree, bavail) = (50_000u64, 0u64);
        assert_eq!(agent_blocks(Some(EXT_SUPER_MAGIC), bfree, bavail), bfree);
        assert_eq!(agent_blocks(Some(XFS), bfree, bavail), 0);
        assert_eq!(agent_blocks(None, bfree, bavail), 0);
        let bytes = agent_blocks(Some(EXT_SUPER_MAGIC), bfree, bavail) * 4096;
        assert_eq!(
            storage_finding("/var/lib/northnarrow", bytes, 1 << 20),
            None,
            "the agent's records still have room"
        );
        // root's own blocks gone too: full
        assert_eq!(
            storage_finding(
                "/var/lib/northnarrow",
                agent_blocks(Some(EXT_SUPER_MAGIC), 10, 0) * 4096,
                1 << 20
            )
            .unwrap()
            .kind,
            STORAGE_FULL
        );
        // the room read here is that of the agent's own view
        let code = include_str!("self_integrity.rs");
        let at = code.find("fn room(dir: &str)").unwrap();
        let body = &code[at..at + code[at..].find("\n}\n").unwrap()];
        assert!(
            body.contains("agent_blocks(magic, st.f_bfree as u64, st.f_bavail as u64)"),
            "{body}"
        );
    }

    /// The review of #668 (P2-2): a step of the wall clock found at a round
    /// whose row could not be written is signed by a later round that can,
    /// with when it was found — it was lost for good (the step is seen
    /// once).
    #[test]
    fn a_clock_step_whose_row_failed_is_signed_later() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = checker_with_log(dir.path());
        c.signals.kernel_done = true;
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir(&path).unwrap();
        // a step of the wall clock at a round whose appends fail
        c.signals.clock.offset = Some(0);
        let first = c.signals.events();
        assert_eq!(first.len(), 1, "{first:?}");
        assert_eq!(first[0].kind, CLOCK_JUMP);
        c.sign_events(first, false, 1_800_000_000);
        assert_eq!(c.signals.pending.waiting.len(), 1, "it waits");
        std::fs::remove_dir(&path).unwrap();
        // the next rounds can write
        for _ in 0..3 {
            let ev = c.signals.events();
            c.sign_events(ev, false, 1_800_000_030);
        }
        c.apply(
            vec![finding("unit_dropin", "/probe.conf (mtime 1)")],
            5_000,
            false,
        );
        let ops = audit_ops(&path);
        assert!(
            ops.iter().any(|(_, k)| k == "unit_dropin"),
            "the log writes: {ops:?}"
        );
        let rows = audit_rows(&path, CLOCK_JUMP);
        assert_eq!(rows.len(), 1, "the step signed once: {ops:?}");
        assert_eq!(rows[0]["extra"]["found_at"], 1_800_000_000u64);
        assert_eq!(rows[0]["extra"]["signed_late"], true);
        assert!(c.signals.pending.waiting.is_empty());
    }

    /// The review of #668 (P2-2): the kernel's comparison is made once a boot
    /// — a downgrade whose row the first round could not write is signed by
    /// a later round, High, with when it was found.
    #[test]
    fn a_kernel_downgrade_whose_row_failed_is_signed_later() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = checker_with_log(dir.path());
        let older = older_kernel("b1 6.8.0-49-generic\n", "b2", "6.8.0-31-generic").unwrap();
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir(&path).unwrap();
        c.sign_events(vec![older], true, 1_800_000_000);
        std::fs::remove_dir(&path).unwrap();
        c.sign_events(Vec::new(), false, 1_800_000_030);
        c.sign_events(Vec::new(), false, 1_800_000_060);
        let rows = audit_rows(&path, KERNEL_OLDER);
        assert_eq!(rows.len(), 1, "signed once");
        assert_eq!(rows[0]["extra"]["severity"], "high");
        assert_eq!(rows[0]["extra"]["found_at"], 1_800_000_000u64);
    }

    /// The review of #668 (P2-2): the events that wait are bounded; past the
    /// bound each is counted, and the count is signed — one row of its kind
    /// — once those that waited are.
    #[test]
    fn the_events_that_wait_are_bounded_and_the_rest_counted() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = checker_with_log(dir.path());
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir(&path).unwrap();
        let steps: Vec<Finding> = (0..MAX_PENDING_EVENTS + 3)
            .map(|i| finding(CLOCK_JUMP, &format!("step {i}")))
            .collect();
        c.sign_events(steps, false, 1_800_000_000);
        assert_eq!(c.signals.pending.waiting.len(), MAX_PENDING_EVENTS);
        std::fs::remove_dir(&path).unwrap();
        c.sign_events(Vec::new(), false, 1_800_000_030);
        let rows = audit_rows(&path, CLOCK_JUMP);
        assert_eq!(
            rows.len(),
            MAX_PENDING_EVENTS + 1,
            "the kept and their count"
        );
        let last = rows.last().unwrap()["extra"]["detail"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(last.starts_with("3 more clock_jump events"), "{last}");
        assert!(c.signals.pending.waiting.is_empty() && c.signals.pending.dropped.is_empty());
    }

    /// The review of #668, the mini-hunt: a refused shutdown marker found
    /// while the audit log could not be written stays in its file until its
    /// row is signed (the file was removed whatever the appends did); a
    /// cgroup floor's restore, taken once, waits like the events.
    #[test]
    fn a_refused_marker_or_a_floor_s_restore_whose_row_failed_is_signed_later() {
        let dir = tempfile::tempdir().unwrap();
        let (mut c, path) = checker_with_log(dir.path());
        let rejected = dir.path().join("agent.shutdown_rejected");
        std::fs::write(&rejected, "not a record\n").unwrap();
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir(&path).unwrap();
        c.sign_rejected_shutdowns(&rejected, false);
        let restored = finding("limit_floor_restored", "memory.max restored");
        c.sign_events(vec![restored], false, 1_800_000_000);
        assert!(rejected.exists(), "kept until signed");
        std::fs::remove_dir(&path).unwrap();
        c.sign_rejected_shutdowns(&rejected, false);
        c.sign_events(Vec::new(), false, 1_800_000_030);
        assert!(!rejected.exists(), "removed once signed");
        assert_eq!(audit_rows(&path, "shutdown_marker_rejected").len(), 1);
        let rows = audit_rows(&path, "limit_floor_restored");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["extra"]["signed_late"], true);
    }

    fn audit_rows(path: &Path, kind: &str) -> Vec<serde_json::Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|v| v["op"] == AUDIT_OP && v["extra"]["kind"] == kind)
            .collect()
    }

    /// The review of #668 (P3-1): a last-boot record that cannot be read (a
    /// directory, a FIFO, one past its bound) was an error at every round —
    /// never compared, never written again, every later boot silent. It is
    /// this boot's comparison as unverifiable now, and written again; a
    /// record that cannot be replaced is a try ([`KERNEL_RECORD_TRIES`]).
    #[test]
    fn an_unreadable_kernel_record_is_signed_unverifiable_and_written_again() {
        let dir = tempfile::tempdir().unwrap();
        let np = &crate::chainlog::NoProtection;
        let rec = dir.path().join("last-boot-kernel");
        let read = |p: &Path| std::fs::read_to_string(p).unwrap();
        // past its bound
        std::fs::write(&rec, "b1 6.8.0-49-generic\n".repeat(40)).unwrap();
        let (f, recorded) =
            kernel_record_round(&rec, "b2", "6.8.0-31-generic", np, &mut Unmade::default());
        let f = f.unwrap();
        assert_eq!(f.kind, KERNEL_OLDER);
        assert!(f.detail.contains("unverifiable"), "{}", f.detail);
        assert!(recorded);
        assert_eq!(read(&rec), "b2 6.8.0-31-generic\n", "written again");
        // compared normally at the next boot
        let (f, _) =
            kernel_record_round(&rec, "b3", "6.8.0-49-generic", np, &mut Unmade::default());
        assert_eq!(f, None);
        // a FIFO
        std::fs::remove_file(&rec).unwrap();
        let c = std::ffi::CString::new(rec.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (f, recorded) =
            kernel_record_round(&rec, "b4", "6.8.0-49-generic", np, &mut Unmade::default());
        assert!(f.unwrap().detail.contains("unverifiable"));
        assert!(recorded);
        assert_eq!(read(&rec), "b4 6.8.0-49-generic\n");
        // a directory: signed, and not replaced — a try
        std::fs::remove_file(&rec).unwrap();
        std::fs::create_dir(&rec).unwrap();
        let (f, recorded) =
            kernel_record_round(&rec, "b5", "6.8.0-49-generic", np, &mut Unmade::default());
        assert!(f.unwrap().detail.contains("unverifiable"));
        assert!(!recorded);
        let mut s = HostSignals::default();
        for _ in 0..KERNEL_RECORD_TRIES {
            assert!(!s.kernel_done);
            assert_eq!(s.kernel_read(Err(std::io::Error::other("refused"))), None);
        }
        assert!(
            s.kernel_done,
            "views refused: given up for the run, not every 30 s"
        );
    }

    /// The review of #668 (P3-2): Ubuntu numbers its cloud and OEM kernels'
    /// ABI apart from the generic one — a switch of flavour compares the
    /// upstream versions only (it was a High downgrade); within a flavour
    /// every number counts.
    #[test]
    fn a_switch_of_kernel_flavour_compares_the_upstream_version_only() {
        assert_eq!(release_flavour("6.8.0-1016-aws"), "aws");
        assert_eq!(release_flavour("5.14.0-611.5.1.el9_7.x86_64"), "el_.x_");
        assert_eq!(release_flavour("6.12.41+deb13-amd64"), "deb-amd");
        assert_eq!(upstream_numbers("6.8.0-1016-aws"), vec![6, 8, 0]);
        assert_eq!(
            older_kernel("b1 6.8.0-1016-aws", "b2", "6.8.0-49-generic"),
            None
        );
        assert_eq!(
            older_kernel("b1 5.15.0-1070-azure", "b2", "5.15.0-204-generic"),
            None
        );
        let f = older_kernel("b1 6.8.0-1016-aws", "b2", "5.15.0-204-generic").unwrap();
        assert!(
            f.detail
                .contains("another flavour (aws before, generic now)"),
            "{}",
            f.detail
        );
        assert!(older_kernel("b1 6.8.0-1016-aws", "b2", "6.8.0-1012-aws").is_some());
        // an Enterprise Linux minor is the same flavour
        assert!(
            older_kernel(
                "b1 5.14.0-611.5.1.el9_7.x86_64",
                "b2",
                "5.14.0-503.11.1.el9_5.x86_64"
            )
            .is_some()
        );
    }

    /// The review of #668 (P3-3), a known limit: the threshold is a step per
    /// round — steps under it, round after round, move the wall clock
    /// without a finding (100 steps of 1.9 s here). KNOWN_LIMITATIONS says so.
    #[test]
    fn steps_of_the_wall_clock_under_the_threshold_are_not_signed() {
        let mut w = ClockWatch::default();
        let mut boot: i128 = 0;
        let mut real: i128 = 1_000_000_000_000;
        assert!(w.step(real, boot).is_none());
        for _ in 0..100 {
            boot += 30_000_000_000;
            real += 30_000_000_000 + 1_900_000_000;
            assert!(w.step(real, boot).is_none());
        }
    }

    /// Lot 2.6: the round runs the host's signals — the state findings with
    /// the round's (judged inside no window), the events once each, the
    /// directories' baseline at the start.
    #[test]
    fn the_round_runs_the_host_signals() {
        let code = include_str!("self_integrity.rs");
        let at = code.find("fn collect_round(").unwrap();
        let body = &code[at..at + code[at..].find("fn apply(").unwrap()];
        assert!(body.contains("c.extend(self.signals.state(&self.own_files, window_open));"));
        assert!(body.contains(".is_some_and(|g| g.window.is_window_open());"));
        let at = code
            .find("    fn round(&mut self, at_boot: bool) {")
            .unwrap();
        let body = &code[at..at + code[at..].find("\n    }\n}\n").unwrap()];
        assert!(body.contains("let mut events = self.signals.events();"));
        assert!(body.contains(
            "antitamper_bpf::cgroup_floors::take_restores()\n                .into_iter()"
        ));
        assert!(body.contains(
            "self.sign_events(events, at_boot, unix_now());\n        self.own_dropins_round(at_boot);"
        ));
        let at = code.find("pub fn spawn<G").unwrap();
        assert!(code[at..].contains("checker.signals.baseline(&own);"));
    }

    /// Lot 2.6 (C106b): the round notes `kernel.ftrace_enabled` = 0 (its
    /// degradation) before its restore puts the value back — the blinding
    /// is signed as such whatever the manifest's refresh did.
    #[test]
    fn the_round_notes_ftrace_off_before_it_restores_it() {
        use crate::boot::degradation;
        let _g = degradation::TEST_LOCK.lock();
        degradation::reset_for_tests();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("proc/sys/kernel");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("ftrace_enabled"), "0\n").unwrap();
        note_ftrace_first(d.path());
        let s = degradation::snapshot();
        assert!(s.iter().any(|l| l.starts_with("ftrace_enabled: ")), "{s:?}");
        degradation::reset_for_tests();
        let code = include_str!("self_integrity.rs");
        let at = code.find("fn collect_round(").unwrap();
        let body = &code[at..at + code[at..].find("fn apply(").unwrap()];
        let n = body.find("note_ftrace_first(Path::new(\"/\"));").unwrap();
        let c = body.find("crate::sysctl_guard::check(").unwrap();
        assert!(n < c, "noted before the restore");
    }

    /// Lot 2.6 (A13): the round trims the agent's heap once every
    /// [`TRIM_EVERY`], counted from the last trim (or its start).
    #[test]
    fn the_round_trims_the_heap_once_every_five_minutes() {
        let t0 = std::time::Instant::now();
        let mut t = HeapTrim::new(t0);
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert!(!t.due(at(0)));
        assert!(!t.due(at(299)));
        assert!(t.due(at(300)));
        assert!(!t.due(at(301)), "counted from the last trim");
        assert!(!t.due(at(599)));
        assert!(t.due(at(620)));
        assert!(!t.due(at(900)));
        assert!(t.due(at(920)));
        assert!(TRIM_EVERY >= Duration::from_secs(60) && TRIM_EVERY <= Duration::from_secs(900));
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            let _ = trim_heap();
        }
    }

    /// Lot 2.6 (the CI's privileged worker suites): the trim runs in the
    /// round's loop, after each round, off the runtime — no thread of its
    /// own (a thread in `main` made every sandboxed worker refuse its
    /// sandbox).
    #[test]
    fn the_heap_trim_is_the_round_s_and_starts_no_thread() {
        let code = include_str!("self_integrity.rs");
        let at = code.find("pub fn spawn<G").unwrap();
        let body = &code[at..at + code[at..].find("\n}\n").unwrap()];
        assert!(body.contains("let mut trim = HeapTrim::new(std::time::Instant::now());"));
        assert!(body.contains(
            "checker.round(false));\n            if trim.due(std::time::Instant::now()) {\n                crate::runtime::off_the_runtime(trim_heap);"
        ));
        let at = code.find("pub fn trim_heap()").unwrap();
        let f = &code[at..at + code[at..].find("\n}\n").unwrap()];
        assert!(!f.contains("spawn") && !f.contains("thread"), "{f}");
    }

    /// External audit NN-AUD-114: a directory of rewritten overlays cannot
    /// grow the state or the audit log without bound.
    #[test]
    fn findings_per_kind_are_capped() {
        let mut v: Vec<Finding> = (0..200)
            .map(|i| Finding {
                kind: "config_overlay",
                detail: format!("/etc/northnarrow/f{i:03}.local (1 bytes, sha256 00…)"),
            })
            .collect();
        v.push(finding("unit_dropin", "/a.conf (mtime 1)"));
        let capped = cap_per_kind(v);
        let overlays: Vec<&Finding> = capped
            .iter()
            .filter(|f| f.kind == "config_overlay")
            .collect();
        assert_eq!(overlays.len(), MAX_PER_KIND + 1);
        assert!(capped.contains(&finding(
            "config_overlay",
            &format!(
                "{} more config_overlay findings not listed (cap {MAX_PER_KIND} per round)",
                200 - MAX_PER_KIND
            )
        )));
        // the same ones are listed every round: the first by detail
        assert!(
            capped
                .iter()
                .any(|f| f.detail.starts_with("/etc/northnarrow/f000.local"))
        );
        assert!(
            !capped
                .iter()
                .any(|f| f.detail.starts_with("/etc/northnarrow/f199.local"))
        );
        assert!(capped.contains(&finding("unit_dropin", "/a.conf (mtime 1)")));
    }

    fn lim(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    /// External audit NN-AUD-113: a limit that appears or vanishes after
    /// the baseline is drift. Before the fix only a value present in both
    /// was compared, so a move to the root cgroup (every cgroup file gone)
    /// was silent.
    #[test]
    fn limit_appearing_or_vanishing_after_baseline_is_reported() {
        let mut w = LimitWatch::default();
        let boot = lim(&[
            ("agent oom_score_adj", "-999"),
            ("agent cgroup", "/user.slice/x.scope"),
            ("agent memory.max", "max"),
        ]);
        assert!(w.observe(&boot, &[]).is_empty());
        let moved = lim(&[
            ("agent oom_score_adj", "-999"),
            ("agent cgroup", "/"),
            ("agent pids.max", "512"),
        ]);
        let f = w.observe(&moved, &[]);
        let got: Vec<(&str, &str)> = f.iter().map(|x| (x.kind, x.detail.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("limit_changed", "agent cgroup: /user.slice/x.scope → /"),
                ("limit_removed", "agent memory.max: max → absent"),
                ("limit_appeared", "agent pids.max: absent → 512"),
            ]
        );
        // back to the baseline: nothing
        assert!(w.observe(&boot, &[]).is_empty());
    }

    /// External audit NN-AUD-113: the shipped units' values are parsed as
    /// the cgroup files show them.
    /// Lab PR 130: `cpu.max` vanished when systemd dropped the cpu
    /// controller after a daemon-reload — not drift; a changed value is.
    #[test]
    fn an_optional_limit_vanishing_is_not_drift() {
        let expected = vec![ExpectedLimit {
            name: "agent cpu.max".to_string(),
            value: "max 100000".to_string(),
            required: false,
        }];
        let mut w = LimitWatch::default();
        let seen = |v: &str| vec![("agent cpu.max".to_string(), v.to_string())];
        assert!(w.observe(&seen("max 100000"), &expected).is_empty());
        assert!(w.observe(&[], &expected).is_empty(), "absent: not drift");
        let f = w.observe(&seen("50000 100000"), &expected);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "limit_unexpected");
    }

    /// The review of #582 (F5): the agent unit's cgroup is the shipped
    /// unit's own — its `Slice=` and its name, as the eBPF programs and
    /// `start_check` build it (`common::wire`). It named `system.slice`
    /// after the units had moved, and both checks that read it were dead.
    #[test]
    fn the_agent_unit_cgroup_is_the_shipped_unit_s_slice_and_name() {
        let slice = unit_directive(AGENT_UNIT, "Slice").expect("the agent unit sets Slice=");
        assert_eq!(slice, common::wire::OUR_SLICE);
        assert_eq!(
            AGENT_UNIT_CGROUP,
            format!("/{slice}/{}", common::wire::AGENT_UNIT)
        );
        assert_eq!(
            unit_directive(WATCHDOG_UNIT, "Slice"),
            Some(common::wire::OUR_SLICE)
        );
    }

    #[test]
    fn expected_limits_match_the_shipped_units() {
        let e: Vec<(String, String, bool)> = expected_limits()
            .into_iter()
            .map(|e| (e.name, e.value, e.required))
            .collect();
        let want = |n: &str, v: &str, r: bool| (n.to_string(), v.to_string(), r);
        assert_eq!(
            e,
            vec![
                want("agent cgroup", AGENT_UNIT_CGROUP, true),
                // lot 370 (F10-4): -999, the units' and every host's
                want("agent oom_score_adj", "-999", true),
                // lot 381: the Phase 6b sizes (768M, 1G)
                want("agent memory.high", "805306368", true),
                want("agent memory.max", "1073741824", true),
                want("agent pids.max", "512", true),
                want("agent cpu.max", "max 100000", false),
                want(LIMIT_NNP, "1", true),
                want(LIMIT_SECCOMP, "2", true),
                want(LIMIT_CORE, "0", true),
                want("watchdog oom_score_adj", "-999", false),
            ]
        );
        assert_eq!(systemd_bytes("64M").as_deref(), Some("67108864"));
        assert_eq!(systemd_bytes("infinity").as_deref(), Some("max"));
        assert_eq!(systemd_bytes("10%"), None);
    }

    /// External audit NN-AUD-113: a limit changed in the 15 s before the
    /// first round (the lab probe: `echo 100M >` the agent cgroup's
    /// `memory.max`, bypassing systemd) is compared with the unit, not
    /// taken as the baseline. Before the fix the boot round only stored it.
    #[test]
    fn boot_limits_differing_from_the_unit_are_reported() {
        let mut w = LimitWatch::default();
        let boot = lim(&[
            ("agent oom_score_adj", "-999"),
            ("agent cgroup", AGENT_UNIT_CGROUP),
            ("agent memory.max", "104857600"),
            ("agent memory.high", "805306368"),
            ("agent pids.max", "512"),
            ("agent cpu.max", "max 100000"),
            ("agent cgroup.freeze", "0"),
            (LIMIT_NNP, "1"),
            (LIMIT_SECCOMP, "2"),
            (LIMIT_CORE, "0"),
        ]);
        let f = w.observe(&boot, &expected_limits());
        let got: Vec<(&str, &str)> = f.iter().map(|x| (x.kind, x.detail.as_str())).collect();
        assert_eq!(
            got,
            vec![(
                "limit_unexpected",
                "agent memory.max: expected 1073741824 (unit), found 104857600"
            )]
        );
        // put back as the unit sets it: the finding goes away
        let mut fixed = boot.clone();
        fixed[2].1 = "1073741824".to_string();
        assert!(w.observe(&fixed, &[]).is_empty());
        // without the cpu controller cpu.max is not required
        let mut w = LimitWatch::default();
        let no_cpu: Vec<_> = fixed
            .iter()
            .filter(|(n, _)| n != "agent cpu.max")
            .cloned()
            .collect();
        assert!(w.observe(&no_cpu, &expected_limits()).is_empty());
    }

    /// External audit NN-AUD-113: the watchdog registers after the agent;
    /// its value is compared with its unit's at the first readable round,
    /// its absence is not drift, and without the unit's expectations its
    /// first value is adopted.
    #[test]
    fn watchdog_oom_is_baselined_late_against_expected() {
        let base = [
            ("agent oom_score_adj", "-999"),
            ("agent cgroup", AGENT_UNIT_CGROUP),
        ];
        let mut w = LimitWatch::default();
        let full = |extra: &[(&str, &str)]| {
            let mut v = lim(&base);
            v.extend(lim(&[
                ("agent memory.max", "1073741824"),
                ("agent memory.high", "805306368"),
                ("agent pids.max", "512"),
                (LIMIT_NNP, "1"),
                (LIMIT_SECCOMP, "2"),
                (LIMIT_CORE, "0"),
            ]));
            v.extend(lim(extra));
            v
        };
        assert!(w.observe(&full(&[]), &expected_limits()).is_empty());
        let f = w.observe(&full(&[("watchdog oom_score_adj", "1000")]), &[]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, "limit_unexpected");
        assert_eq!(
            f[0].detail,
            "watchdog oom_score_adj: expected -999 (unit), found 1000"
        );
        assert!(
            w.observe(&full(&[("watchdog oom_score_adj", "-999")]), &[])
                .is_empty()
        );
        assert!(
            w.observe(&full(&[]), &[]).is_empty(),
            "a restarting watchdog is not drift"
        );

        // manual run: adopted at first sight, then compared
        let mut w = LimitWatch::default();
        assert!(w.observe(&lim(&base), &[]).is_empty());
        let mut v = lim(&base);
        v.extend(lim(&[("watchdog oom_score_adj", "-999")]));
        assert!(w.observe(&v, &[]).is_empty());
        v[2].1 = "1000".to_string();
        let f = w.observe(&v, &[]);
        assert_eq!(f[0].kind, "limit_changed");
    }

    /// Lot 370 (F10-4): the agent and the watchdog are the host OOM
    /// killer's last pick on any host — both units set -999 (not -1000:
    /// their own memory cgroup must still end a leak), the agent keeps its
    /// memory cap, and the check expects -999 whatever the cap: the value
    /// DEP-005 raised to 0 on a host the cap cannot bind (a 4 or 8 GiB
    /// guest), and -1000, are drift. On main the agent ran at 0 on such a
    /// host and -500 elsewhere, and the watchdog at -900: root that made
    /// every other process exempt chose when the OOM killer emptied the
    /// agent's role.
    #[test]
    fn the_agent_and_the_watchdog_are_the_oom_killer_s_last_pick() {
        assert_eq!(antitamper_bpf::PINNED_OOM_SCORE_ADJ, -999);
        for unit in [AGENT_UNIT, WATCHDOG_UNIT] {
            assert_eq!(unit_directive(unit, "OOMScoreAdjust"), Some("-999"));
            // the cap a leak meets: kept
            assert!(
                unit_directive(unit, "MemoryMax")
                    .and_then(systemd_bytes)
                    .is_some()
            );
        }
        let host = |oom: &str| {
            lim(&[
                ("agent oom_score_adj", oom),
                ("agent cgroup", AGENT_UNIT_CGROUP),
                ("agent memory.max", "1073741824"),
                ("agent memory.high", "805306368"),
                ("agent pids.max", "512"),
                (LIMIT_NNP, "1"),
                (LIMIT_SECCOMP, "2"),
                (LIMIT_CORE, "0"),
            ])
        };
        let mut w = LimitWatch::default();
        assert!(w.observe(&host("-999"), &expected_limits()).is_empty());
        // -1000 too: it would exempt the agent from its own cgroup's OOM
        for relaxed in ["0", "-500", "-1000"] {
            let mut w = LimitWatch::default();
            let f = w.observe(&host(relaxed), &expected_limits());
            assert_eq!(f.len(), 1, "{f:?}");
            assert_eq!(
                f[0].detail,
                format!("agent oom_score_adj: expected -999 (unit), found {relaxed}")
            );
        }
    }

    /// External audit DEP-005 (the triage's note): every limit the units set
    /// is one [`expected_limits`] understands. A `MemoryMax=70%`, a
    /// `TasksMax=infinity` or an `OOMScoreAdjust` that is not a number
    /// would drop its expectation without a word.
    #[test]
    fn every_limit_the_units_set_is_understood() {
        for key in ["MemoryHigh", "MemoryMax"] {
            let v = unit_directive(AGENT_UNIT, key).unwrap_or_else(|| panic!("{key}"));
            assert!(systemd_bytes(v).is_some(), "{key}={v}");
        }
        let tasks = unit_directive(AGENT_UNIT, "TasksMax").expect("TasksMax");
        assert!(
            tasks.chars().all(|c| c.is_ascii_digit()),
            "TasksMax={tasks}"
        );
        for unit in [AGENT_UNIT, WATCHDOG_UNIT] {
            let adj = unit_directive(unit, "OOMScoreAdjust").expect("OOMScoreAdjust");
            assert!(adj.parse::<i32>().is_ok(), "OOMScoreAdjust={adj}");
        }
        let names: Vec<String> = expected_limits().into_iter().map(|e| e.name).collect();
        for want in [
            "agent oom_score_adj",
            "agent memory.high",
            "agent memory.max",
            "agent pids.max",
            "watchdog oom_score_adj",
            LIMIT_NNP,
            LIMIT_SECCOMP,
            LIMIT_CORE,
        ] {
            assert!(names.iter().any(|n| n == want), "{want} missing: {names:?}");
        }
    }

    /// R14c: the unit's hardening is expected of the process — no new
    /// privileges, a seccomp filter, no core — and read as the kernel
    /// shows it.
    #[test]
    fn the_unit_s_confinement_is_expected_and_read() {
        let want: Vec<(String, String)> = expected_limits()
            .into_iter()
            .filter(|e| [LIMIT_NNP, LIMIT_SECCOMP, LIMIT_CORE].contains(&e.name.as_str()))
            .map(|e| {
                assert!(e.required, "{}", e.name);
                (e.name, e.value)
            })
            .collect();
        assert_eq!(
            want,
            [
                (LIMIT_NNP.to_string(), "1".to_string()),
                (LIMIT_SECCOMP.to_string(), "2".to_string()),
                (LIMIT_CORE.to_string(), "0".to_string()),
            ]
        );
        for key in [
            "SystemCallFilter",
            "SystemCallArchitectures",
            "LockPersonality",
        ] {
            assert!(unit_directive(AGENT_UNIT, key).is_some(), "{key}");
        }
        let status = "Name:\tnorthnarrow-age\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t3\n";
        assert_eq!(status_field(status, "NoNewPrivs").as_deref(), Some("1"));
        assert_eq!(status_field(status, "Seccomp").as_deref(), Some("2"));
        assert_eq!(
            status_field(status, "Seccomp_filters").as_deref(),
            Some("3")
        );
        assert_eq!(status_field(status, "CapEff"), None);
        let limits = "Limit                     Soft Limit           Hard Limit           Units     \n\
                      Max cpu time              unlimited            unlimited            seconds   \n\
                      Max core file size        0                    0                    bytes     \n";
        assert_eq!(core_limit(limits).as_deref(), Some("0"));
        assert_eq!(core_limit("Max cpu time unlimited\n"), None);
        // this process: the fields are there
        let own = limits_for_test();
        assert!(own.iter().any(|(n, _)| n == LIMIT_CORE), "{own:?}");
        assert!(own.iter().any(|(n, _)| n == LIMIT_SECCOMP), "{own:?}");
        assert!(own.iter().any(|(n, _)| n == LIMIT_NNP), "{own:?}");
    }

    /// R14c: a process found without its confinement at boot — a filter
    /// gone, `no_new_privs` off, a core limit raised — is drift against the
    /// unit.
    #[test]
    fn a_process_without_the_unit_s_confinement_is_drift() {
        let host = |nnp: &str, sec: &str, core: &str| {
            lim(&[
                ("agent oom_score_adj", "-999"),
                ("agent cgroup", AGENT_UNIT_CGROUP),
                ("agent memory.max", "1073741824"),
                ("agent memory.high", "805306368"),
                ("agent pids.max", "512"),
                (LIMIT_NNP, nnp),
                (LIMIT_SECCOMP, sec),
                (LIMIT_CORE, core),
            ])
        };
        let mut w = LimitWatch::default();
        assert!(
            w.observe(&host("1", "2", "0"), &expected_limits())
                .is_empty()
        );
        let mut w = LimitWatch::default();
        let f = w.observe(&host("0", "0", "unlimited"), &expected_limits());
        let got: Vec<&str> = f.iter().map(|x| x.detail.as_str()).collect();
        assert_eq!(
            got,
            [
                "agent core limit: expected 0 (unit), found unlimited",
                "agent no_new_privs: expected 1 (unit), found 0",
                "agent seccomp: expected 2 (unit), found 0",
            ]
        );
        assert!(f.iter().all(|x| x.kind == "limit_unexpected"));
    }

    fn limits_for_test() -> Vec<(String, String)> {
        limits(Path::new("/nonexistent/watchdog.pid"))
    }

    /// Lab PR 230 (D0 of the dependency plan): the overlay hash the
    /// self-integrity round reports, pinned before the sha2 0.11 bump.
    mod crypto_vectors {
        use super::*;

        /// Protects: an overlay's short SHA-256 in the self-integrity report survives the bump.
        #[test]
        fn overlay_short_sha256_is_pinned() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("process-comm-allowlist.local"), "abc").unwrap();
            let f = config_overlays(dir.path());
            assert_eq!(f.len(), 1, "{f:?}");
            assert_eq!(
                f[0].detail,
                format!(
                    "{} (3 bytes, sha256 ba7816bf8f01cfea…)",
                    dir.path().join("process-comm-allowlist.local").display()
                )
            );
        }
    }

    /// Fix round 3 of #567 (the coordinator's decision): a pin removed while
    /// the agent holds its link is a High (`bpf_pin_vanished`), pinned again
    /// from the descriptor; one that cannot be says why.
    #[test]
    fn a_removed_held_pin_is_a_high_pinned_again() {
        use antitamper_bpf::held::{Kind, Lost, Vanished};
        let v = |lost| Vanished {
            path: PathBuf::from("/sys/fs/bpf/northnarrow/link_task_kill"),
            kind: Kind::Link,
            id: 7,
            lost,
        };
        let f = held_pin_findings(vec![v(Lost::Removed)], |_| Ok(()));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "bpf_pin_vanished");
        assert!(high_kind(f[0].kind));
        assert!(
            f[0].detail.starts_with(
                "/sys/fs/bpf/northnarrow/link_task_kill: the agent's link 7: its pin is gone;"
            ),
            "{}",
            f[0].detail
        );
        assert!(
            f[0].detail.contains("attached while the agent runs"),
            "{}",
            f[0].detail
        );
        assert!(
            f[0].detail.ends_with("pinned again from it"),
            "{}",
            f[0].detail
        );
        let f = held_pin_findings(vec![v(Lost::Replaced)], |_| {
            Err(anyhow::anyhow!(
                "not pinned again: its pin names another object"
            ))
        });
        assert!(
            f[0].detail.contains("its pin names another object;"),
            "{}",
            f[0].detail
        );
        assert!(
            f[0].detail
                .ends_with("not pinned again: its pin names another object"),
            "{}",
            f[0].detail
        );
    }

    /// Fix round 3 of #567: the bpffs's last mount gone takes every pin of
    /// the directory — one High for the directory with its counts, nothing
    /// pinned again (never into a new bpffs or a mount over it).
    #[test]
    fn a_lost_pin_directory_is_one_high_never_repinned() {
        use antitamper_bpf::held::{Kind, Lost, Vanished};
        let v = |name: &str, kind| Vanished {
            path: Path::new("/sys/fs/bpf/northnarrow").join(name),
            kind,
            id: 1,
            lost: Lost::DirectoryGone,
        };
        let f = held_pin_findings(
            vec![
                v("link_task_kill", Kind::Link),
                v("prog_task_kill", Kind::Prog),
                v("link_sb_umount", Kind::Link),
            ],
            |_| panic!("a lost directory is never pinned into"),
        );
        assert_eq!(f.len(), 1);
        assert!(high_kind(f[0].kind));
        assert!(
            f[0].detail.starts_with(
                "/sys/fs/bpf/northnarrow: gone, with the pins of 2 links and 1 programs"
            ),
            "{}",
            f[0].detail
        );
        assert!(
            f[0].detail
                .contains("attached while the agent runs, not across a restart"),
            "{}",
            f[0].detail
        );
        assert!(held_pin_findings(Vec::new(), |_| Ok(())).is_empty());
    }

    /// Lot 2.0 (named): every round reads the keyboard's SysRq mask and
    /// signs a mask that lets the keyboard signal processes as its own
    /// finding (an advisory, `nn_evidence::held`) — read only: the round's
    /// restore (`sysctl_guard::check`) never names it.
    #[test]
    fn the_round_signs_a_keyboard_sysrq_mask_that_signals_processes() {
        let code = include_str!("self_integrity.rs");
        let at = code.find("fn collect_round(").unwrap();
        let end = at + code[at..].find("fn apply(").unwrap();
        let body = &code[at..end];
        let p = body
            .find("if let Some(detail) = crate::sysctl_guard::sysrq_posture(Path::new(\"/\")) {")
            .expect("the SysRq mask read by the round");
        assert!(body[p..].contains(
            "c.push(Finding {\n                kind: \"sysrq_keyboard_signals\",\n                detail,\n            });"
        ));
        assert_eq!(
            nn_evidence::held::hold_of("sysrq_keyboard_signals", "detected"),
            nn_evidence::held::Hold::Advisory
        );
    }

    /// Named test: a rollback's start gate left beside the running agent is
    /// a finding of the round outside a window, held while found; inside a
    /// window — the take-down's tree window included — it is the install's
    /// own.
    #[test]
    fn a_rollback_lock_beside_the_running_agent_is_found_outside_a_window() {
        let d = tempfile::tempdir().unwrap();
        let lock = d.path().join("upgrade-rollback.lock");
        assert!(rollback_lock_finding(&lock, false).is_none());
        std::fs::create_dir(&lock).unwrap();
        assert!(rollback_lock_finding(&lock, true).is_none());
        let f = rollback_lock_finding(&lock, false).expect("found");
        assert_eq!(f.kind, "upgrade_rollback_lock");
        assert_eq!(
            nn_evidence::held::hold_of(f.kind, "detected"),
            nn_evidence::held::Hold::WhileFound
        );
        // a rollback that found its copies changed: High, held until an
        // acknowledgement (its record removed ends nothing)
        let record = d.path().join("rollback-refused");
        assert!(rollback_refused_finding(&record, "x").is_none());
        std::fs::write(&record, "x").unwrap();
        let f = rollback_refused_finding(&record, "found its copies changed").expect("found");
        assert!(
            f.detail
                .contains("rollback found its copies changed and stopped")
        );
        assert!(high_kind(f.kind));
        assert_eq!(
            nn_evidence::held::hold_of(f.kind, "detected"),
            nn_evidence::held::Hold::UntilAcknowledged
        );
        let code = include_str!("self_integrity.rs");
        let at = code.find("fn collect_round(").unwrap();
        let body = &code[at..at + code[at..].find("fn apply(").unwrap()];
        assert!(body.contains(
            "c.extend(rollback_lock_finding(\n            \
             Path::new(crate::upgrade_rollback::ROLLBACK_LOCK_PATH),\n            window_open || tree_open,\n        ));"
        ));
        assert!(body.contains(".is_some_and(|g| g.window.tree_window_open());"));
        // a file it could not place: its own record, said as such
        for (path, what) in [
            (
                "ROLLBACK_REFUSED_PATH",
                "found its copies changed since the backup",
            ),
            ("ROLLBACK_UNPLACED_PATH", "could not place every file"),
        ] {
            assert!(body.contains(&format!(
                "c.extend(rollback_refused_finding(\n            \
                 Path::new(crate::upgrade_rollback::{path}),\n            \"{what}\",\n        ));"
            )));
        }
    }

    /// Named test (lot 2.8i, the review of #689, F1): bash's start-up
    /// variables or the loader's injection set for our units — a drop-in,
    /// PID 1's `DefaultEnvironment=`, the manager's runtime environment —
    /// are signed high (`unit_env_hostile`) by the round, held while found;
    /// a drop-in's other harms stay `unit_dropin_harmful`.
    #[test]
    fn the_round_signs_hostile_environment_for_our_units_high() {
        assert!(high_kind(UNIT_ENV_HOSTILE));
        assert!(!high_kind("unit_dropin_harmful"));
        assert_eq!(
            nn_evidence::held::hold_of(UNIT_ENV_HOSTILE, "detected"),
            nn_evidence::held::Hold::WhileFound
        );
        let code = include_str!("self_integrity.rs");
        let at = code.find("fn collect_round(").unwrap();
        let end = at + code[at..].find("fn apply(").unwrap();
        let body = &code[at..end];
        let guard = body
            .find("crate::host_dropins::Kind::Harmful if env_hostile(&h) => UNIT_ENV_HOSTILE,")
            .expect("the hostile arm");
        let plain = body
            .find("crate::host_dropins::Kind::Harmful => \"unit_dropin_harmful\",")
            .unwrap();
        assert!(guard < plain, "the guard before the plain arm");
        assert!(body.contains("let env_hostile = crate::host_dropins::sets_shell_env;"));
        let m = body
            .find("crate::host_dropins::manager_env_findings(")
            .expect("the manager's environment read by the round");
        assert!(body[m..].contains("kind: UNIT_ENV_HOSTILE,"));
        // a drop-in of our own units' directories the round does not move
        // (from before the install, or not movable): high too (the lab of
        // the review of #689: one written while the agent was down was
        // signed `own_dropin_preinstall_harmful`, not high)
        let flat = code.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains(
            "kind: if crate::host_dropins::why_sets_hostile_env(&h.why) { UNIT_ENV_HOSTILE } else { \"own_dropin_preinstall_harmful\" },"
        ));
        assert!(flat.contains(
            "} else if crate::host_dropins::why_sets_hostile_env(&m.detail()) { // lot 2.8i (the review of #689, F1): kept, and hostile UNIT_ENV_HOSTILE } else { \"own_dropin_not_moved\" },"
        ));
        assert!(crate::host_dropins::why_sets_hostile_env(
            "at the agent's start, there before the agent was installed, sets \
             Environment=BASH_ENV=/x SHELLOPTS=noexec: BASH_ENV set in our units' environment"
        ));
        assert!(!crate::host_dropins::why_sets_hostile_env(
            "sets Environment=FOO=1: FOO set in our units' environment"
        ));
    }

    /// Fix round 3 of #567: the round reads the held pins outside a window
    /// only, and pins again through `held::repin`.
    #[test]
    fn the_round_reads_held_pins_outside_a_window() {
        let code = include_str!("self_integrity.rs");
        let at = code.find("fn collect_round(").unwrap();
        let end = at + code[at..].find("fn apply(").unwrap();
        let body = &code[at..end];
        let w = body
            .find("is_some_and(|g| g.window.is_window_open())")
            .expect("the window test");
        let h = body
            .find("antitamper_bpf::held::vanished(),")
            .expect("the held pins read");
        assert!(w < h);
        assert!(body[h..].starts_with(
            "antitamper_bpf::held::vanished(),\n                antitamper_bpf::held::repin,"
        ));
    }
}
