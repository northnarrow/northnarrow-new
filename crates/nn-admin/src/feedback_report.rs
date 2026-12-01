//! `nn-admin feedback-report`: an anonymous report about how NorthNarrow
//! behaves on this host, which the user reads and, if they want, sends by
//! hand. Nothing here opens a network connection or a socket: the report is
//! a file (the `no_socket_in_the_feedback_code` test holds the module to
//! it).
//!
//! Privacy by an allowlist of fields, never by stripping personal data out
//! of free text. [`Report`] is the whole schema; every string it holds is
//! either a word of a closed list compiled into nn-admin (`&'static str`) or
//! a [`Built`] value made only from numbers. A raw string read from the host
//! (a path, a process name, a degradation's detail, a rule id) is only ever
//! COMPARED with those lists: a value that is not on a list becomes `other`,
//! it is never copied. The field list is [`FIELDS`], held equal to the
//! report's JSON and to `docs/FEEDBACK.md` by the tests.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

pub mod collect;
pub mod invite;

/// The report's format.
pub const SCHEMA: &str = "northnarrow-feedback/1";
/// The window's default length, in days.
pub const DEFAULT_DAYS: u32 = 7;
/// The longest window.
pub const MAX_DAYS: u32 = 30;
/// Where to share a report.
pub const DISCUSSION_URL: &str = "https://github.com/northnarrow/northnarrow-new/discussions/645";
/// The issue template for a report.
pub const ISSUE_URL: &str =
    "https://github.com/northnarrow/northnarrow-new/issues/new?template=feedback-report.yml";

/// Every field of the report, as a JSON path (`[]`: each element of a
/// list). The documented allowlist: `docs/FEEDBACK.md` lists the same, and
/// a report's JSON has exactly these (tests).
pub const FIELDS: &[&str] = &[
    "schema",
    "generated_on",
    "days",
    "northnarrow.version",
    "northnarrow.agent_version",
    "northnarrow.response_mode",
    "northnarrow.posture",
    "northnarrow.deny_hooks_attached",
    "northnarrow.deny_hooks_expected",
    "northnarrow.deny_self_test",
    "northnarrow.rule_modes[].rule",
    "northnarrow.rule_modes[].mode",
    "host.distro",
    "host.distro_version",
    "host.kernel",
    "host.arch",
    "host.cpus",
    "host.ram",
    "host.lsms[]",
    "host.btf",
    "host.bpf_lsm",
    "activity[].rule",
    "activity[].actor_class",
    "activity[].actor",
    "activity[].user",
    "activity[].would_deny",
    "activity[].denied",
    "activity[].alerted",
    "health.samples",
    "health.cpu_percent_p50",
    "health.cpu_percent_p99",
    "health.rss_mib_p50",
    "health.rss_mib_p99",
    "health.event_drops[].stage",
    "health.event_drops[].count",
    "health.degradations[].code",
    "health.degradations[].runs",
    "health.attach_errors[].code",
    "health.attach_errors[].count",
    "health.restarts",
    "health.uptime",
    "chains.checked",
    "chains.verify_failures[].chain",
    "chains.verify_failures[].count",
];

/// The word for anything not on a list.
pub const OTHER: &str = "other";
/// The word for a value that could not be read.
pub const UNKNOWN: &str = "unknown";

pub use built::Built;

/// [`Built`] and its only constructors: its field is private to this
/// module, so nothing else (the collector, the invitation, the CLI) can
/// make one from a string it read (`nothing_builds_a_report_string_but_its_constructors`
/// holds the module to these).
mod built {
    use serde::Serialize;

    /// A string of the report made only of digits, dots and dashes, and at
    /// most one word of a closed list: never a copy of what the host holds.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    #[serde(transparent)]
    pub struct Built(String);

    impl Built {
        /// `YYYY-MM-DD` of `day` (days since 1970-01-01).
        pub fn day(day: i64) -> Self {
            let (y, m, d) = super::civil_from_days(day);
            Built(format!("{y:04}-{m:02}-{d:02}"))
        }

        /// The text.
        pub fn as_str(&self) -> &str {
            &self.0
        }

        /// `s` when it is 1 to `max` groups of 1–4 digits joined by dots
        /// ([`super::numbers`]).
        pub(super) fn version(s: &str, max: usize) -> Option<Self> {
            super::numbers(s, max).map(Built)
        }

        /// The kernel's release, rebuilt from its numbers and a flavour of
        /// the list: `6.8.0-45-generic`, `5.14.0-427.el9`, `6.12.12`.
        /// Anything a custom build adds (a name, a host) is dropped.
        pub(super) fn kernel(release: &str) -> Option<Self> {
            use super::{EL_TAGS, KERNEL_FLAVOURS, numbers};
            let release = release.trim();
            let end = release
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .unwrap_or(release.len());
            let base = numbers(release[..end].trim_end_matches('.'), 3)?;
            let rest = &release[end..];
            let mut out = base;
            // the distribution's build number: `-45`, `-427.13.1`
            if let Some(r) = rest.strip_prefix('-') {
                let n_end = r
                    .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                    .unwrap_or(r.len());
                if let Some(abi) = numbers(r[..n_end].trim_end_matches('.'), 4) {
                    out.push('-');
                    out.push_str(&abi);
                }
                let tail = &r[n_end..];
                if let Some(f) = tail
                    .strip_prefix('-')
                    .and_then(|t| KERNEL_FLAVOURS.iter().find(|f| **f == t))
                {
                    out.push('-');
                    out.push_str(f);
                } else if let Some(tag) = r
                    .split(['.', '_', '-'])
                    .find_map(|w| EL_TAGS.iter().find(|t| **t == w))
                {
                    out.push('.');
                    out.push_str(tag);
                }
            }
            Some(Built(out))
        }
    }
}

/// The whole report: the allowlist, as types.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub generated_on: Built,
    pub days: u32,
    pub northnarrow: Program,
    pub host: Host,
    /// `None` (`unknown`) when the detections could not be read.
    pub activity: Option<Vec<Activity>>,
    pub health: Health,
    pub chains: Chains,
}

/// NorthNarrow itself: its version and how it is set to act.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Program {
    /// This nn-admin's version (compiled in).
    pub version: &'static str,
    /// The running agent's version against it: `same`, `different`,
    /// `unknown`.
    pub agent_version: &'static str,
    /// `enforce` or `detect-only` (the response layer's shadow mode).
    pub response_mode: &'static str,
    /// `observing` … `combat`.
    pub posture: &'static str,
    pub deny_hooks_attached: Option<u64>,
    pub deny_hooks_expected: Option<u64>,
    /// `denied` (the deny hooks run), `not_denied`, `inconclusive`.
    pub deny_self_test: &'static str,
    /// The rules the policy file on disk sets a mode for; `None`
    /// (`unknown`) when it could not be read.
    pub rule_modes: Option<Vec<RuleMode>>,
}

/// One rule's mode in the policy file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct RuleMode {
    pub rule: &'static str,
    pub mode: &'static str,
}

/// The kind of system: never which system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Host {
    pub distro: &'static str,
    pub distro_version: Option<Built>,
    pub kernel: Option<Built>,
    pub arch: &'static str,
    pub cpus: Option<u32>,
    /// A size class.
    pub ram: &'static str,
    /// `None` (`unknown`) when the kernel's list could not be read.
    pub lsms: Option<Vec<&'static str>>,
    pub btf: Option<bool>,
    /// `active` or `not active`.
    pub bpf_lsm: &'static str,
}

/// How often a rule fired in the window, for one class of actor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Activity {
    pub rule: &'static str,
    pub actor_class: &'static str,
    /// The executable's name, only for a well-known distro program in a
    /// standard system directory ([`collect`]'s index); else `null`.
    pub actor: Option<&'static str>,
    /// `root` or `non-root`.
    pub user: &'static str,
    pub would_deny: u64,
    pub denied: u64,
    pub alerted: u64,
}

/// NorthNarrow's own health.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Health {
    /// How many times the agent's CPU and memory were sampled now.
    pub samples: u32,
    pub cpu_percent_p50: Option<f64>,
    pub cpu_percent_p99: Option<f64>,
    pub rss_mib_p50: Option<u64>,
    pub rss_mib_p99: Option<u64>,
    /// `None` (`unknown`), as `degradations` and `restarts`, when the
    /// heartbeat chain could not be read.
    pub event_drops: Option<Vec<EventDrop>>,
    pub degradations: Option<Vec<Degradation>>,
    /// `None` (`unknown`) when the boot's manifest could not be read.
    pub attach_errors: Option<Vec<AttachError>>,
    pub restarts: Option<u64>,
    /// A bucket.
    pub uptime: &'static str,
}

/// Events lost at one stage of their path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventDrop {
    pub stage: &'static str,
    pub count: u64,
}

/// A degradation's code, and in how many of the agent's runs it was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Degradation {
    pub code: &'static str,
    pub runs: u64,
}

/// A hook or a sensor that did not attach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttachError {
    pub code: &'static str,
    pub count: u64,
}

/// The signed chains' verification: counts only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Chains {
    pub checked: bool,
    /// `None` (`unknown`) when not checked.
    pub verify_failures: Option<Vec<ChainFailure>>,
}

/// One chain's lines that did not verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainFailure {
    pub chain: &'static str,
    pub count: u64,
}

/// A value read from the host, or why it could not be read (the report
/// says `unknown` for it: it never invents a value).
pub type Read<T> = Result<T, std::io::ErrorKind>;

/// What [`collect`] read of the host, raw: it may hold anything, personal
/// data included. Only [`build`] reads it, and only through the lists.
#[derive(Debug, Clone)]
pub struct Inputs {
    /// Today, in days since 1970-01-01 (UTC).
    pub today: i64,
    pub os_release: Read<String>,
    pub kernel_release: Read<String>,
    pub arch: Option<String>,
    pub cpus: Read<u32>,
    pub mem_total_kib: Read<u64>,
    pub lsm: Read<String>,
    pub btf: Read<bool>,
    /// The detections chain's lines (every file).
    pub detections: Read<Vec<String>>,
    /// The heartbeat chain's lines.
    pub heartbeats: Read<Vec<String>>,
    /// The newest capability manifest row's `extra` (the audit chain).
    pub manifest: Read<String>,
    /// The rule policy file's text.
    pub rule_policy: Read<String>,
    /// The agent's process sampled now.
    pub samples: Vec<Sample>,
    /// Each chain's verification lines, `(chain, verified)`; `None`: not
    /// checked.
    pub chain_lines: Option<Vec<(String, bool)>>,
}

impl Default for Inputs {
    /// Nothing read.
    fn default() -> Self {
        let none = std::io::ErrorKind::NotFound;
        Inputs {
            today: 0,
            os_release: Err(none),
            kernel_release: Err(none),
            arch: None,
            cpus: Err(none),
            mem_total_kib: Err(none),
            lsm: Err(none),
            btf: Err(none),
            detections: Err(none),
            heartbeats: Err(none),
            manifest: Err(none),
            rule_policy: Err(none),
            samples: Vec::new(),
            chain_lines: None,
        }
    }
}

/// One sample of the agent's process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// When, in ms from the first sample.
    pub at_ms: u64,
    /// `utime + stime`, in clock ticks (`USER_HZ`, 100 on Linux).
    pub cpu_ticks: u64,
    pub rss_kib: u64,
}

/// `/proc`'s clock ticks per second (`USER_HZ`: the ABI's 100 on every
/// architecture Linux runs NorthNarrow on).
pub const USER_HZ: u64 = 100;

// ---------------------------------------------------------------- lists

/// Distributions by their `os-release` `ID`.
const DISTROS: &[&str] = &[
    "almalinux",
    "alpine",
    "amzn",
    "arch",
    "centos",
    "debian",
    "elementary",
    "fedora",
    "gentoo",
    "kali",
    "linuxmint",
    "manjaro",
    "nixos",
    "ol",
    "opensuse-leap",
    "opensuse-tumbleweed",
    "pop",
    "raspbian",
    "rhel",
    "rocky",
    "sles",
    "ubuntu",
    "void",
    "zorin",
];

/// Architectures.
const ARCHES: &[&str] = &[
    "aarch64",
    "arm",
    "loongarch64",
    "powerpc64",
    "powerpc64le",
    "riscv64",
    "s390x",
    "x86",
    "x86_64",
];

/// Linux security modules (`/sys/kernel/security/lsm`).
const LSMS: &[&str] = &[
    "apparmor",
    "bpf",
    "capability",
    "evm",
    "ima",
    "integrity",
    "ipe",
    "landlock",
    "loadpin",
    "lockdown",
    "safesetid",
    "selinux",
    "smack",
    "tomoyo",
    "yama",
];

/// Kernel build flavours (the release's last word).
const KERNEL_FLAVOURS: &[&str] = &[
    "amd64",
    "arm64",
    "aws",
    "azure",
    "cloud-amd64",
    "cloud-arm64",
    "gcp",
    "generic",
    "generic-64k",
    "ibm",
    "kvm",
    "lowlatency",
    "nvidia",
    "oracle",
    "raspi",
    "rt-amd64",
    "rt-arm64",
];

/// RHEL-like release tags (`.el9`).
const EL_TAGS: &[&str] = &[
    "el7", "el8", "el9", "el10", "fc40", "fc41", "fc42", "fc43", "fc44",
];

/// Postures.
const POSTURES: &[&str] = &["observing", "alerted", "engaged", "combat"];

/// The deny hooks' self-test outcomes.
const SELF_TESTS: &[&str] = &["denied", "not_denied", "inconclusive"];

/// The agent's degradation sources (the part of the agent before `: `).
const DEGRADATION_CODES: &[&str] = &[
    "anti_tamper",
    "bpf_lsm",
    "capabilities",
    "copy_failed",
    "degradation_notes",
    "deny_self_test",
    "dns_answer",
    "dns_sensor",
    "exec_policy",
    "exec_sensor",
    "exploit_guard",
    "file_sensor",
    "fork_parent",
    "key_memory",
    "lsm_hook_args",
    "module_sensor",
    "move_guard_self_test",
    "net_drain",
    "net_sensor",
    "nodns_allow",
    "profile",
    "rule_policy",
    "runtime_copy_compare",
    "stdio_probe",
    "telemetry_probe",
    "thread_caps",
    "tracepoint_offsets",
];

/// The chains `chain verify` names.
const CHAIN_NAMES: &[&str] = &[
    "audit",
    "canary_registry",
    "canary_access",
    "detections",
    "status_events",
    "netflow",
    "fim_drift",
    "actions",
    "heartbeat",
];

/// The rule policy's modes.
const MODES: &[&str] = &["off", "audit", "alert", "enforce"];

/// The word of `list` equal to `s`, else [`OTHER`].
fn word(list: &[&'static str], s: &str) -> &'static str {
    list.iter().find(|w| **w == s).copied().unwrap_or(OTHER)
}

// ---------------------------------------------------------------- build

/// The report of `inputs` over the last `days` days (`1..=MAX_DAYS`). Pure:
/// the same inputs give the same report.
pub fn build(inputs: &Inputs, days: u32) -> Report {
    let days = days.clamp(1, MAX_DAYS);
    let from = window_start(inputs.today, days);
    let in_window = |ts: Option<&str>| {
        ts.and_then(day_of)
            .is_some_and(|d| d >= from && d <= inputs.today)
    };
    let manifest: Option<Value> = inputs
        .manifest
        .as_deref()
        .ok()
        .and_then(|m| serde_json::from_str(m).ok());
    // a chain that could not be read: its numbers unknown, never zero
    let beats: Option<Vec<Value>> = inputs.heartbeats.as_ref().ok().map(|lines| {
        lines
            .iter()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|b| in_window(b.get("ts").and_then(Value::as_str)))
            .collect()
    });
    let lsms = inputs.lsm.as_deref().ok().map(lsm_list);
    Report {
        schema: SCHEMA,
        generated_on: Built::day(inputs.today),
        days,
        northnarrow: program(
            manifest.as_ref(),
            beats.as_deref().unwrap_or(&[]),
            inputs.rule_policy.as_deref(),
        ),
        host: Host {
            distro: distro(inputs.os_release.as_deref().ok()),
            distro_version: distro_version(inputs.os_release.as_deref().ok()),
            kernel: inputs
                .kernel_release
                .as_deref()
                .ok()
                .and_then(kernel_version),
            arch: inputs.arch.as_deref().map_or(UNKNOWN, |a| word(ARCHES, a)),
            cpus: inputs.cpus.ok().map(|c| c.min(4096)),
            ram: ram_class(inputs.mem_total_kib.ok()),
            bpf_lsm: match &lsms {
                None => UNKNOWN,
                Some(l) if l.contains(&"bpf") => "active",
                Some(_) => "not active",
            },
            lsms,
            btf: inputs.btf.ok(),
        },
        activity: inputs
            .detections
            .as_ref()
            .ok()
            .map(|lines| activity(lines, &in_window)),
        health: health(&inputs.samples, beats.as_deref(), manifest.as_ref()),
        chains: chains(inputs.chain_lines.as_deref()),
    }
}

/// The first day of a window of `days` days (`1..=MAX_DAYS`) ending
/// `today`, in days since 1970-01-01.
pub fn window_start(today: i64, days: u32) -> i64 {
    today - i64::from(days.clamp(1, MAX_DAYS)) + 1
}

/// `program`: the version, the modes.
fn program(
    manifest: Option<&Value>,
    beats: &[Value],
    policy: Result<&str, &std::io::ErrorKind>,
) -> Program {
    let newest = beats.last();
    let agent = newest
        .and_then(|b| b.get("version"))
        .and_then(Value::as_str);
    let ours = env!("CARGO_PKG_VERSION");
    let u = |v: Option<&Value>| v.and_then(Value::as_u64);
    Program {
        version: ours,
        agent_version: match agent {
            None => UNKNOWN,
            Some(v) if v == ours => "same",
            Some(_) => "different",
        },
        response_mode: match manifest
            .and_then(|m| m.get("detect_only"))
            .and_then(Value::as_bool)
        {
            None => UNKNOWN,
            Some(true) => "detect-only",
            Some(false) => "enforce",
        },
        posture: newest
            .and_then(|b| b.get("posture"))
            .and_then(Value::as_str)
            .map_or(UNKNOWN, |p| word(POSTURES, p)),
        deny_hooks_attached: u(manifest.and_then(|m| m.pointer("/deny_hooks/attached"))),
        deny_hooks_expected: u(manifest.and_then(|m| m.pointer("/deny_hooks/expected"))),
        deny_self_test: manifest
            .and_then(|m| m.get("deny_self_test"))
            .and_then(Value::as_str)
            .map_or(UNKNOWN, |s| {
                word(SELF_TESTS, s.split(':').next().unwrap_or(""))
            }),
        rule_modes: rule_modes(policy),
    }
}

/// The modes the rule policy gives, by rule, as the agent's start reads the
/// file (the built-in policy without one; `None`, unknown, when the file
/// could not be read); never its exemptions (paths, uids, units).
fn rule_modes(policy: Result<&str, &std::io::ErrorKind>) -> Option<Vec<RuleMode>> {
    use nn_core::decision::rule_policy::{DEFAULT_LOCAL, boot_policy};
    let text = match policy {
        Ok(t) => Some(t),
        Err(std::io::ErrorKind::NotFound) => None,
        Err(_) => return None,
    };
    let boot = boot_policy(text.map(|t| (std::path::Path::new(DEFAULT_LOCAL), t)));
    let mut out: Vec<RuleMode> = boot
        .policy
        .modes()
        .map(|(rule, mode)| RuleMode {
            rule: rule_word(rule),
            mode: word(MODES, mode.keyword()),
        })
        .collect();
    out.sort();
    Some(out)
}

/// A rule id of the catalogue compiled in, else [`OTHER`].
fn rule_word(id: &str) -> &'static str {
    nn_core::decision::catalogue::doc(id).map_or(OTHER, |d| d.id)
}

/// The `ID` of `os-release`, if a distribution of the list.
fn distro(os_release: Option<&str>) -> &'static str {
    match os_release.and_then(|t| os_release_value(t, "ID")) {
        None => UNKNOWN,
        Some(id) => word(DISTROS, &id),
    }
}

/// `VERSION_ID`, when it is numbers: `24.04`, `13`, `9.4`.
fn distro_version(os_release: Option<&str>) -> Option<Built> {
    let v = os_release.and_then(|t| os_release_value(t, "VERSION_ID"))?;
    Built::version(&v, 3)
}

/// The value of `key` in an `os-release` text, unquoted.
fn os_release_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.trim().split_once('=')?;
        (k == key).then(|| v.trim().trim_matches(['"', '\'']).to_string())
    })
}

/// `s` when it is 1 to `max` groups of 1–4 digits joined by dots.
fn numbers(s: &str, max: usize) -> Option<String> {
    let groups: Vec<&str> = s.split('.').collect();
    let ok = !groups.is_empty()
        && groups.len() <= max
        && groups
            .iter()
            .all(|g| !g.is_empty() && g.len() <= 4 && g.bytes().all(|b| b.is_ascii_digit()));
    ok.then(|| groups.join("."))
}

/// The kernel's release, rebuilt from its numbers and a flavour of the
/// list ([`Built::kernel`]).
fn kernel_version(release: &str) -> Option<Built> {
    Built::kernel(release)
}

/// The RAM's size class.
fn ram_class(kib: Option<u64>) -> &'static str {
    let Some(kib) = kib else { return UNKNOWN };
    let gib = kib / (1024 * 1024);
    match gib {
        0..2 => "under 2 GiB",
        2..4 => "2-4 GiB",
        4..8 => "4-8 GiB",
        8..16 => "8-16 GiB",
        16..32 => "16-32 GiB",
        32..64 => "32-64 GiB",
        64..128 => "64-128 GiB",
        _ => "128 GiB or more",
    }
}

/// The active LSMs, in the kernel's order, each a word of the list.
fn lsm_list(lsm: &str) -> Vec<&'static str> {
    lsm.trim()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| word(LSMS, s.trim()))
        .collect()
}

/// What a detection's `response` says happened, as the report counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It would have acted: shadow, detect-only, audit.
    WouldDeny,
    /// NorthNarrow acted, or refused (in the kernel or before it), or tried
    /// to act (the record says how it went).
    Denied,
    /// It let the operation through and recorded it, or only recorded.
    Alerted,
}

/// How the agent's records' `response` begins, and what each form says
/// happened — by what the record says was done, never by its sensor: an
/// anti-tamper record that let the operation through (`not refused: signal
/// 9 … let through`, a load held inside a window, a mount noted) is not a
/// denial. A response of none of these forms is an action's name
/// (`KillProcess`, `KillProcess (already gone)`): [`Outcome::Denied`].
/// The agent's `every_anti_tamper_response_has_a_form_the_feedback_report_knows`
/// holds every anti-tamper response to a form of this list.
pub const RESPONSE_FORMS: &[(&str, Outcome)] = &[
    // shadow and detect-only (`would have: KillProcess`), audit (`would
    // deny (audit): the exec ran`, `would refuse`)
    ("would ", Outcome::WouldDeny),
    ("suppressed", Outcome::WouldDeny),
    // a rule that only records
    ("none", Outcome::Alerted),
    // anti-tamper: let through, recorded
    ("not refused", Outcome::Alerted),
    // `recorded: the exec ran`, `recorded only (…)`, a window ring's record
    ("recorded", Outcome::Alerted),
    // `denied in kernel (…)`, `denied at exec (EACCES)`
    ("denied", Outcome::Denied),
    // `refused (-EPERM) and killed …`, `refused by the coexistence policy`
    ("refused", Outcome::Denied),
    // a read-mode check the hook refused (the kernel's outcome not observed)
    ("the hook refused", Outcome::Denied),
    ("killed", Outcome::Denied),
    // enforce, the kill could not be sent (the record says so)
    ("enforce:", Outcome::Denied),
];

/// The form of [`RESPONSE_FORMS`] `response` begins with (`none` whole).
pub fn response_form(response: &str) -> Option<(&'static str, Outcome)> {
    RESPONSE_FORMS.iter().copied().find(|(form, _)| {
        if *form == "none" {
            response == "none"
        } else {
            response.starts_with(form)
        }
    })
}

/// What a detection's `response` says happened (no response: none).
pub fn outcome_of(response: Option<&str>) -> Outcome {
    response_form(response.unwrap_or("none")).map_or(Outcome::Denied, |(_, o)| o)
}

/// The detections of the window, counted by rule and class of actor.
fn activity(lines: &[String], in_window: &dyn Fn(Option<&str>) -> bool) -> Vec<Activity> {
    type Key = (
        &'static str,
        &'static str,
        Option<&'static str>,
        &'static str,
    );
    let mut counts: BTreeMap<Key, [u64; 3]> = BTreeMap::new();
    for line in lines {
        let Ok(r) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if !in_window(r.get("ts").and_then(Value::as_str)) {
            continue;
        }
        let rule = r
            .get("rule_id")
            .and_then(Value::as_str)
            .map_or(OTHER, rule_word);
        let exe = r.get("exe").and_then(Value::as_str);
        let comm = r.pointer("/principal/comm").and_then(Value::as_str);
        let (class, actor) = collect::actor(exe, comm);
        let user = match r.pointer("/principal/uid").and_then(Value::as_u64) {
            Some(0) => "root",
            Some(_) => "non-root",
            None => UNKNOWN,
        };
        // the same rule's detections acted on but not recorded since this one
        let n = 1 + r
            .get("suppressed_before")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let c = counts.entry((rule, class, actor, user)).or_default();
        let i = match outcome_of(r.get("response").and_then(Value::as_str)) {
            Outcome::WouldDeny => 0,
            Outcome::Denied => 1,
            Outcome::Alerted => 2,
        };
        c[i] = c[i].saturating_add(n);
    }
    counts
        .into_iter()
        .map(|((rule, actor_class, actor, user), c)| Activity {
            rule,
            actor_class,
            actor,
            user,
            would_deny: c[0],
            denied: c[1],
            alerted: c[2],
        })
        .collect()
}

/// The health part: the samples, and the heartbeat's beats of the window
/// (`None`: the chain could not be read, its numbers unknown).
fn health(samples: &[Sample], beats: Option<&[Value]>, manifest: Option<&Value>) -> Health {
    let (cpu, rss) = sample_stats(samples);
    let read = beats.is_some();
    let beats = beats.unwrap_or(&[]);
    // per run: the beats' counters are since the run started
    let mut runs: BTreeMap<String, (Vec<u64>, BTreeSet<&'static str>)> = BTreeMap::new();
    let mut restarts = 0u64;
    for b in beats {
        if b.get("kind").and_then(Value::as_str) == Some("start") {
            restarts += 1;
        }
        let run = b
            .get("run")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let entry = runs.entry(run).or_default();
        if let Some(loss) = b.get("loss").and_then(Value::as_array) {
            for (i, n) in loss
                .iter()
                .enumerate()
                .take(nn_evidence::heartbeat::STAGE_NAMES.len())
            {
                if entry.0.len() <= i {
                    entry.0.resize(i + 1, 0);
                }
                entry.0[i] = entry.0[i].max(n.as_u64().unwrap_or(0));
            }
        }
        for d in b
            .get("degradations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let source = d
                .as_str()
                .and_then(|s| s.split_once(": "))
                .map_or("", |(s, _)| s);
            entry.1.insert(word(DEGRADATION_CODES, source));
        }
    }
    let mut drops = vec![0u64; nn_evidence::heartbeat::STAGE_NAMES.len()];
    let mut degradations: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (loss, degs) in runs.values() {
        for (i, n) in loss.iter().enumerate() {
            drops[i] = drops[i].saturating_add(*n);
        }
        for d in degs {
            *degradations.entry(*d).or_default() += 1;
        }
    }
    let uptime_ms = beats
        .last()
        .and_then(|b| b.get("uptime_ms"))
        .and_then(Value::as_u64);
    Health {
        samples: u32::try_from(samples.len()).unwrap_or(u32::MAX),
        cpu_percent_p50: cpu.map(|c| c.0),
        cpu_percent_p99: cpu.map(|c| c.1),
        rss_mib_p50: rss.map(|r| r.0),
        rss_mib_p99: rss.map(|r| r.1),
        event_drops: read.then(|| {
            if beats.is_empty() {
                Vec::new()
            } else {
                nn_evidence::heartbeat::STAGE_NAMES
                    .iter()
                    .zip(drops)
                    .map(|(stage, count)| EventDrop { stage, count })
                    .collect()
            }
        }),
        degradations: read.then(|| {
            degradations
                .into_iter()
                .map(|(code, runs)| Degradation { code, runs })
                .collect()
        }),
        attach_errors: attach_errors(manifest),
        restarts: read.then_some(restarts),
        uptime: uptime_bucket(uptime_ms),
    }
}

/// The hooks and sensors of the newest boot's manifest that did not attach,
/// by kind; counts only, never their names or why (`None`: no manifest
/// read, unknown).
fn attach_errors(manifest: Option<&Value>) -> Option<Vec<AttachError>> {
    let m = manifest?;
    let len = |p: &str| m.pointer(p).and_then(Value::as_array).map_or(0, Vec::len) as u64;
    let codes = [
        ("deny_hook_missing", len("/deny_hooks/missing")),
        ("observe_hook_missing", len("/deny_hooks/observe_missing")),
        ("source_on_fallback", len("/fallbacks")),
        ("source_missing", len("/missing")),
    ];
    Some(
        codes
            .into_iter()
            .map(|(code, count)| AttachError { code, count })
            .collect(),
    )
}

/// The agent's uptime, as a bucket.
fn uptime_bucket(ms: Option<u64>) -> &'static str {
    const H: u64 = 3_600_000;
    match ms {
        None => UNKNOWN,
        Some(ms) if ms < H => "under 1 hour",
        Some(ms) if ms < 24 * H => "1 hour to 1 day",
        Some(ms) if ms < 7 * 24 * H => "1 to 7 days",
        Some(ms) if ms < 30 * 24 * H => "7 to 30 days",
        Some(_) => "30 days or more",
    }
}

/// `(p50, p99)` of the CPU (% of one CPU, one decimal, between samples) and
/// of the RSS (MiB).
#[allow(clippy::type_complexity)]
fn sample_stats(samples: &[Sample]) -> (Option<(f64, f64)>, Option<(u64, u64)>) {
    let mut cpu: Vec<u64> = samples
        .windows(2)
        .filter_map(|w| {
            let dt = w[1].at_ms.checked_sub(w[0].at_ms).filter(|d| *d > 0)?;
            let ticks = w[1].cpu_ticks.saturating_sub(w[0].cpu_ticks);
            // tenths of a percent: ticks / USER_HZ s over dt ms
            Some(ticks.saturating_mul(1_000_000) / USER_HZ / dt)
        })
        .collect();
    let mut rss: Vec<u64> = samples.iter().map(|s| s.rss_kib / 1024).collect();
    cpu.sort_unstable();
    rss.sort_unstable();
    let tenths = |v: u64| v as f64 / 10.0;
    (
        percentiles(&cpu).map(|(a, b)| (tenths(a), tenths(b))),
        percentiles(&rss),
    )
}

/// The nearest-rank p50 and p99 of sorted `v`.
fn percentiles(v: &[u64]) -> Option<(u64, u64)> {
    if v.is_empty() {
        return None;
    }
    let rank = |p: usize| v[(v.len() * p).div_ceil(100).max(1) - 1];
    Some((rank(50), rank(99)))
}

/// The chains' failed lines, by chain.
fn chains(lines: Option<&[(String, bool)]>) -> Chains {
    let Some(lines) = lines else {
        return Chains {
            checked: false,
            verify_failures: None,
        };
    };
    let mut failures: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (chain, ok) in lines {
        if !ok {
            *failures.entry(word(CHAIN_NAMES, chain)).or_default() += 1;
        }
    }
    Chains {
        checked: true,
        verify_failures: Some(
            failures
                .into_iter()
                .map(|(chain, count)| ChainFailure { chain, count })
                .collect(),
        ),
    }
}

// ---------------------------------------------------------------- days

/// The day of a chain timestamp (`2026-11-30T…`), in days since 1970-01-01.
pub fn day_of(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| ts.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of `z` days since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------- render

/// The notice at the top of the file and on the screen.
pub const NOTICE: &[&str] = &[
    "\u{26a0}  PLEASE READ BEFORE SHARING",
    "",
    "This report contains NO personal data: no user names, no host names,",
    "no IP addresses, none of your file paths and no command lines. It holds",
    "only numbers, and words from fixed lists, about how NorthNarrow itself",
    "behaves on this kind of system: the kind of system, NorthNarrow's",
    "settings, and which well-known system programs set off its rules.",
    "",
    "Please read every line below before you send it. Nothing has been sent,",
    "and nothing will ever be sent automatically: you decide.",
    "",
    "If you choose to share it, you help a small open-source project catch",
    "false alarms on real systems. Thank you!",
];

/// How to share, after the notice.
pub fn share_lines() -> Vec<String> {
    vec![
        "To share it (only after you have read it), paste it in".to_string(),
        format!("  {DISCUSSION_URL}"),
        "or open an issue with the \"Feedback report\" template:".to_string(),
        format!("  {ISSUE_URL}"),
    ]
}

/// The notice as a box of text.
pub fn notice_box() -> String {
    let rule = "=".repeat(74);
    let mut out = format!("{rule}\n");
    for l in NOTICE {
        out.push_str(&format!("  {l}\n").replace("  \n", "\n"));
    }
    out.push('\n');
    for l in share_lines() {
        out.push_str(&format!("  {l}\n"));
    }
    out.push_str(&rule);
    out.push('\n');
    out
}

/// The report as JSON (the same fields as the text).
pub fn to_json(report: &Report) -> Value {
    serde_json::to_value(report).unwrap_or(Value::Null)
}

/// The report's JSON file: the notice first (`_notice`, not a field of the
/// report), then the report.
pub fn render_json(report: &Report) -> String {
    let mut v = serde_json::Map::new();
    let mut notice: Vec<String> = NOTICE.iter().map(|s| s.to_string()).collect();
    notice.extend(share_lines());
    v.insert(
        "_notice".to_string(),
        Value::Array(notice.into_iter().map(Value::String).collect()),
    );
    v.insert("report".to_string(), to_json(report));
    let mut s = serde_json::to_string_pretty(&Value::Object(v)).unwrap_or_default();
    s.push('\n');
    s
}

/// The report as text: the notice, then every field of the JSON, in the
/// order of [`FIELDS`] — a section's values as `name: value`, then its
/// lists of objects as tables.
pub fn render_text(report: &Report) -> String {
    let mut out = notice_box();
    let Value::Object(top) = to_json(report) else {
        return out;
    };
    out.push('\n');
    for (k, v) in ordered(&top, "") {
        match v {
            Value::Object(section) => {
                out.push_str(&format!("\n[{k}]\n"));
                let mut inner = Vec::new();
                for (f, fv) in ordered(section, k) {
                    if is_table(fv) {
                        inner.push((format!("{k}.{f}"), fv));
                    } else {
                        render_value(&mut out, f, fv);
                    }
                }
                for (name, fv) in inner {
                    render_table(&mut out, &name, fv);
                }
            }
            v if is_table(v) => render_table(&mut out, k, v),
            // a list of the report's own (`activity`), empty or unknown:
            // under its header, never read as the section's above
            v @ (Value::Array(_) | Value::Null) if is_list_field(k) => {
                out.push_str(&format!("\n[{k}]\n{}\n", list_text(v)));
            }
            v => render_value(&mut out, k, v),
        }
    }
    out
}

/// Whether the JSON path `path` is a list of [`FIELDS`] (`activity`).
fn is_list_field(path: &str) -> bool {
    FIELDS
        .iter()
        .any(|f| f.strip_prefix(path).is_some_and(|r| r.starts_with("[]")))
}

/// An empty list's text, or an unknown one's.
fn list_text(v: &Value) -> &'static str {
    if v.is_null() { UNKNOWN } else { "(none)" }
}

/// The entries of `map` (at the JSON path `at`) in the order of [`FIELDS`].
fn ordered<'a>(map: &'a serde_json::Map<String, Value>, at: &str) -> Vec<(&'a String, &'a Value)> {
    let rank = |k: &str| {
        let path = if at.is_empty() {
            k.to_string()
        } else {
            format!("{at}.{k}")
        };
        FIELDS
            .iter()
            .position(|f| {
                f.strip_prefix(path.as_str())
                    .is_some_and(|r| r.is_empty() || r.starts_with('.') || r.starts_with('['))
            })
            .unwrap_or(usize::MAX)
    };
    let mut v: Vec<(&String, &Value)> = map.iter().collect();
    v.sort_by_key(|(k, _)| rank(k));
    v
}

fn is_table(v: &Value) -> bool {
    matches!(v, Value::Array(items) if items.first().is_some_and(Value::is_object))
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "-".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `name: value` (a list of values joined; a value that could not be read,
/// `unknown`).
fn render_value(out: &mut String, name: &str, v: &Value) {
    let text = match v {
        Value::Null => UNKNOWN.to_string(),
        Value::Array(items) if items.is_empty() => "(none)".to_string(),
        Value::Array(items) => items.iter().map(scalar).collect::<Vec<_>>().join(", "),
        other => scalar(other),
    };
    out.push_str(&format!("{name}: {text}\n"));
}

/// A list of objects at the JSON path `path`, as a table.
fn render_table(out: &mut String, path: &str, v: &Value) {
    let Value::Array(items) = v else { return };
    let Some(Value::Object(first)) = items.first() else {
        return;
    };
    out.push_str(&format!("\n[{path}]\n"));
    let cols: Vec<&String> = ordered(first, &format!("{path}[]"))
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|i| cols.iter().map(|c| scalar(&i[c.as_str()])).collect())
        .collect();
    let width: Vec<usize> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| {
            rows.iter()
                .map(|r| r[i].len())
                .chain([c.len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |cells: Vec<String>| {
        let mut l = cells
            .iter()
            .zip(&width)
            .map(|(c, w)| format!("{c:<width$}", width = *w))
            .collect::<Vec<_>>()
            .join("  ");
        l.truncate(l.trim_end().len());
        l.push('\n');
        l
    };
    out.push_str(&line(cols.iter().map(|c| c.to_string()).collect()));
    for r in rows {
        out.push_str(&line(r));
    }
}

#[cfg(test)]
mod tests;
