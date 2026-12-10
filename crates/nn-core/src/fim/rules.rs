//! Tappa 9 (C5) — File Integrity Monitoring (FIM) detection
//! rules NN-L-FIM-001..009.
//!
//! Nine rules matching the §7 design table. Each implements the
//! existing [`crate::decision::Rule`] trait and inspects only
//! [`Event::Fim`] variants — non-FIM events return `None`
//! early. The engine evaluates the FIM rules alongside the
//! existing R001..R012 rules; the rule that fires picks the
//! response action + severity, which the agent's existing
//! posture state machine + response executor consume
//! unchanged.
//!
//! ## §13 Q4 + §7 footer lock-ins reflected here
//!
//! - **NN-L-FIM-001, NN-L-FIM-002, NN-L-FIM-008 are Critical**
//!   (KillProcessTree + posture transition to COMBAT in
//!   `agent/src/main.rs::process_event`). The C4 rate-limiter
//!   never throttles Critical events — these rules fire for
//!   every kernel-observed match.
//! - **NN-L-FIM-002 hardlink semantics** (§13 Q2 lock-in): a
//!   Linked op whose destination is in a user-writable directory
//!   (`/tmp/`, `/var/tmp/`, `/dev/shm/`, `/home/`) is Critical — the
//!   kernel reports a link only when its SOURCE inode is watched, so
//!   that is a watched binary given a second name. A Created op there
//!   is recorded (Medium, external audit FIMR-006). Mirrors the C4
//!   `DriftClassifier::classify` Critical arm so the rule + classifier
//!   agree.
//! - **NN-L-FIM-005 log-truncation** is High but log-only
//!   (no kill) — operators legitimately truncate logs;
//!   killing the modifier (often `logrotate`) is the wrong
//!   response. The audit chain captures the event regardless.
//!
//! ## Operator-tunable false-positive guards
//!
//! Every path-prefix rule maintains a `*_WHITELIST` const slot
//! the operator can extend without touching rule bodies. For
//! example NN-L-FIM-006 (operator-installed binaries) often
//! sees legitimate updates from operator package managers;
//! the whitelist exempts well-known signed-update tools by
//! comm.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;

use crate::posture::host::PostureAgent;
use common::wire::InodeKey;
use nn_model::telemetry::{FimEvent, FimOp};
use nn_model::{Event, ResponseAction, Severity, Verdict};
use parking_lot::Mutex;

use crate::anti_tamper::trusted_installer::{OWN_SYSTEMD_UNITS, is_own_unit_dropin};
use crate::decision::Rule;
use crate::decision::attack::{AttackRef, Tactic};
use crate::decision::host::DecisionHost;
use crate::decision::response_policy::{FIM_007_KILL, FIM_009_KILL, PolicySwitch};
use crate::posture::host::PostureHost;
use crate::posture::lineage::AuthSessionTracker;

// ── shared path-prefix sets ────────────────────────────────────────

/// §13 Q2 user-writable directory prefixes — the destination
/// of a hardlink that lands here gets Critical severity in
/// NN-L-FIM-002, mirroring `DriftClassifier::classify`.
const USER_WRITABLE_PREFIXES: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/home/"];

/// NN-L-FIM-001: system-binary paths. Any Modified-op drift
/// against these is Critical (T1485-ish persistence /
/// supply-chain tamper).
const SYSTEM_BINARY_PREFIXES: &[&str] =
    &["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/"];

/// NN-L-FIM-003: sensitive on-disk config exact paths. Modifications
/// are High; the audit chain captures the modifier triple so the
/// operator can correlate with package-manager activity.
const SENSITIVE_CONFIG_EXACT: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/etc/pam.d/sshd",
    "/etc/pam.d/sudo",
];

/// NN-L-FIM-005: log file roots. The rule's name is "log
/// truncated" but in C5 we trigger on any Modified op against
/// these paths whose `new_sha256` differs from baseline AND
/// the file shrunk (size-decrease check happens via the
/// baseline + new size; if either is unknown we err on the
/// side of alerting).
const LOG_ROOT_PREFIXES: &[&str] = &["/var/log/", "/var/audit/"];

/// NN-L-FIM-005 false-positive guard: kernel-resolved exec paths of
/// the rsyslog daemon. A `Modified` op on a [`LOG_ROOT_PREFIXES`] path
/// whose writer `/proc/<pid>/exe` is one of these — AND running as the
/// `syslog` user — AND growing the file (an append) is rsyslogd's own
/// routine logging, not tampering, so it is exempted. `/sbin` and
/// `/usr/sbin` are BOTH listed because merged-`/usr` systems symlink
/// one to the other and `/proc/<pid>/exe` reports whichever is the
/// canonical target; an exact-path match (never `comm`) keeps the
/// exemption tight. A truncation (file shrank) by this same daemon is
/// NOT exempted — it still fires (log-tamper indicator). Sorted.
pub const RSYSLOGD_EXES: &[&str] = &["/sbin/rsyslogd", "/usr/sbin/rsyslogd"];

/// NN-L-FIM-005: the audit daemon's kernel-resolved images, exempted as
/// rsyslogd's appends are, on its own log directory ([`AUDIT_LOG_DIR`])
/// only. It runs as root: only the kernel's record of its `O_APPEND` writes
/// exempts it.
const AUDITD_EXES: &[&str] = &["/sbin/auditd", "/usr/sbin/auditd"];
const AUDIT_LOG_DIR: &str = "/var/log/audit/";

/// NN-L-FIM-006: operator-installed binary roots. Modifications
/// here are Medium (often legit package upgrades), but worth
/// surfacing so an unexpected one stands out.
const OPERATOR_BIN_PREFIXES: &[&str] = &["/usr/local/bin/", "/usr/local/sbin/", "/opt/"];

/// NN-L-FIM-007: cron drop-in roots. Created op against any of
/// these is High — a new cron entry is the canonical
/// persistence mechanism (MITRE T1053 Scheduled Task/Job).
const CRON_DROPIN_PATHS: &[&str] = &[
    "/etc/cron.d/",
    "/etc/cron.daily/",
    "/etc/cron.hourly/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/var/spool/cron/",
    "/etc/crontab",
];

/// NN-L-FIM-008: kernel module file roots. Critical — a
/// modified kmod is a rootkit-class compromise.
const KMOD_PREFIX: &str = "/lib/modules/";

/// Lot 352 (pre-alpha Phase 4, NN-L-FIM-008): the kernel's module trees, at
/// any depth — `/lib/modules/<version>/…`, where the modules and their
/// indexes are, and the same tree as the kernel names it on a merged-`/usr`
/// system (`/lib` a link to `usr/lib`). FIM watches the directory
/// `/lib/modules` itself (its direct children); the file-open sensor
/// reports a write-open anywhere below (`TREE_CRITICAL`), which becomes the
/// `Created` / `Modified` this rule judges.
pub const KMOD_TREES: &[&str] = &[KMOD_PREFIX, "/usr/lib/modules/"];

/// Lot 352: `path` is in a kernel module tree ([`KMOD_TREES`]).
pub fn in_kmod_tree(path: &str) -> bool {
    starts_with_any(path, KMOD_TREES)
}

/// Lot 352: the index files `depmod` writes beside a kernel version's
/// modules — `<tree>/<version>/modules.<name>` (its temporary names too):
/// no module code.
fn is_kmod_index(path: &str) -> bool {
    KMOD_TREES
        .iter()
        .find_map(|t| path.strip_prefix(t))
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(version, leaf)| {
            !version.is_empty() && !leaf.contains('/') && leaf.starts_with("modules.")
        })
}

/// NN-L-FIM-009: systemd unit file roots. Created or Modified
/// op is High — drop-in unit persistence (MITRE T1543.002).
const SYSTEMD_UNIT_PREFIXES: &[&str] = &[
    "/etc/systemd/system/",
    "/lib/systemd/system/",
    "/usr/lib/systemd/system/",
];

// ── helpers ────────────────────────────────────────────────────────

/// Extract the inner `FimEvent` ref from an `Event` or return
/// `None`. All FIM rules call this first.
fn as_fim(e: &Event) -> Option<&FimEvent> {
    match e {
        Event::Fim(fe) => Some(fe),
        _ => None,
    }
}

/// Q8, decided 2026-10-12: a credential file read by a non-root user
/// other than its owner. Not root's read (backups read every home), nor a
/// reader that reads as root does (a backup tool given
/// CAP_DAC_READ_SEARCH), nor a read whose owner is unknown.
fn is_foreign_read(fe: &FimEvent) -> bool {
    fe.owner_uid.is_some_and(|owner| {
        fe.modifier_uid != 0 && fe.modifier_uid != owner && !fe.reader_dac_capable
    })
}

/// Build a Verdict from a FimEvent. The agent's existing
/// `decision::rules::build_verdict` extracts ProcessSpawn
/// fields — we duplicate the shape here for FimEvent so the
/// existing `build_verdict` stays focused on process events
/// (avoids growing an `event` -> conditional-field-extraction
/// match in shared code that already has 6+ Event arms).
fn fim_verdict(
    rule: &dyn Rule,
    fe: &FimEvent,
    action: ResponseAction,
    severity: Severity,
    reasoning: &str,
) -> Verdict {
    // Tappa 10.9 step 1: opens found by the file-open sensor's credential
    // names (every home) are reported: the owner's own editor or SDK opens
    // them too. Q8: another user's read is acted on ([`is_foreign_read`]).
    let foreign = is_foreign_read(fe);
    let (action, reasoning) = if fe.wide_coverage && !foreign {
        (ResponseAction::Log, reasoning.to_string())
    } else if foreign {
        (
            action,
            format!(
                "{reasoning} [uid {} read a file owned by uid {}]",
                fe.modifier_uid,
                fe.owner_uid.unwrap_or_default()
            ),
        )
    } else {
        (action, reasoning.to_string())
    };
    // Lot 373: a creation no kernel record reported says so — its writer is
    // not known, and no pid or name stands in for one.
    let reasoning = if super::unknown_writer::writer_unknown(fe)
        && !reasoning.contains("writer unknown")
    {
        format!(
            "{reasoning} [writer unknown: no kernel record of this creation — the file was found \
             at a look]"
        )
    } else {
        reasoning
    };
    Verdict {
        rule_id: rule.id().to_string(),
        rule_name: rule.name().to_string(),
        category: rule.category().to_string(),
        action,
        severity,
        reasoning,
        event_pid: fe.modifier_pid,
        event_filename: fe.path.clone(),
        timestamp_ns: fe.timestamp_ns,
    }
}

fn starts_with_any(path: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| path.starts_with(p))
}

fn is_user_writable(path: &str) -> bool {
    starts_with_any(path, USER_WRITABLE_PREFIXES)
}

/// Lot 352: the path NN-L-FIM-002 judges for a link's path as the kernel
/// walk names it — the path itself, or, on a filesystem the agent's mount
/// table does not place (`mnt[major:minor:ino]/rel`, a mount of another
/// namespace), the path within that filesystem.
fn link_judged_at(path: &str) -> &str {
    match path.strip_prefix("mnt[").and_then(|p| p.split_once(']')) {
        Some((_, rel)) => rel,
        None => path,
    }
}

/// Resolve a local system user's uid by parsing `/etc/passwd` once.
/// Std-only — no NSS/FFI — which is exactly right for the `syslog`
/// user NN-L-FIM-005 needs: it is always a local account installed by
/// the rsyslog package, never an LDAP/NSS-only identity. Returns `None`
/// if the file is unreadable or the user is absent (caller treats that
/// as "carve-out disabled"). Called once at engine construction, not on
/// the event hot path.
fn resolve_uid_by_name(name: &str) -> Option<u32> {
    // lot 311 (F4): read as bytes — one account whose GECOS is not UTF-8
    // (a Latin-1 full name) hid every account of the file
    resolve_uid_by_name_in(std::path::Path::new("/etc/passwd"), name)
}

/// [`resolve_uid_by_name`] in the file at `path` (tests: a fixture).
fn resolve_uid_by_name_in(path: &std::path::Path, name: &str) -> Option<u32> {
    let body = crate::posture::host::state_text(std::fs::read(path).ok()?);
    parse_passwd_uid(&body, name)
}

/// Pure parser behind [`resolve_uid_by_name`] — find `name`'s uid
/// (colon field 3, 0-indexed 2) in a `/etc/passwd` body. Split out so
/// the parse is unit-testable without touching the real file. Ignores
/// blank/comment lines and malformed rows; first match wins.
///
/// Lot 299 (external bug hunt, editions 1.2/1.3: BUG-66): a malformed row
/// WITH the name (no uid field, or one that is not a number) is ignored
/// like any other malformed row — the first well-formed row with the name
/// wins. It used to end the search with `None`, which turned NN-L-FIM-005's
/// rsyslogd carve-out off.
fn parse_passwd_uid(passwd_body: &str, name: &str) -> Option<u32> {
    for line in passwd_body.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // name:passwd:uid:gid:gecos:home:shell
        let mut fields = line.split(':');
        if fields.next() != Some(name) {
            continue;
        }
        // Skip the password field, then take uid.
        if let Some(uid) = fields.nth(1).and_then(|uid| uid.parse().ok()) {
            return Some(uid);
        }
    }
    None
}

// ── NN-L-FIM-001 — system binary modified ──────────────────────────

/// Modification of any file under `/bin/`, `/sbin/`, `/usr/bin/`,
/// `/usr/sbin/`, or `/usr/lib/`. Critical (system-binary
/// tamper = supply-chain compromise class). Action:
/// KillProcessTree of the modifier. Posture transition handled
/// by the agent's posture state machine on Critical severity.
///
/// Lot 299 (external bug hunt, editions 1.2/1.3: BUG-73): the agent's OWN
/// units in the vendor directory (`/usr/lib/systemd/system/`, where a
/// package ships them) and their drop-ins are under `/usr/lib/` too. A
/// write of one inside an OPEN trusted-installer window is the authorised
/// upgrade NN-L-FIM-009 records at Log/Low (§15.1): this rule answers
/// nothing for it, where it killed the writer's tree at Critical. Only that
/// write — [`own_unit_under_open_window`], the condition NN-L-FIM-009 reads —
/// and only a `Modified` one, the op NN-L-FIM-009 records: with the window
/// closed, for any other unit or file under `/usr/lib/`, and for a
/// permission change that grants power over our unit, the kill stays.
pub struct NnLFim001SystemBinaryModified<H: PostureAgent> {
    installer_override: Arc<H::InstallerWindow>,
}

impl<H: PostureAgent> NnLFim001SystemBinaryModified<H> {
    /// Build with the shared trusted-installer override, as
    /// [`NnLFim009SystemdUnitDropped::new`]: [`fim_rules`] passes the live
    /// handle, the default/test rule sets the inert one (never armed: the
    /// rule kills every write under its prefixes).
    pub fn new(installer_override: Arc<H::InstallerWindow>) -> Self {
        Self { installer_override }
    }
}

impl<H: PostureAgent> Rule for NnLFim001SystemBinaryModified<H> {
    fn id(&self) -> &'static str {
        "NN-L-FIM-001_SystemBinaryModified"
    }
    fn name(&self) -> &'static str {
        "System binary modified"
    }
    fn category(&self) -> &'static str {
        "fim_persistence"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[
            AttackRef::new(Tactic::Persistence, "T1554"),
            AttackRef::new(Tactic::PrivilegeEscalation, "T1548.001"),
        ];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        // Wave 2 (TST-004): a permission or ownership change that hands out
        // power over the binary (a set-id bit, write for group or others, a
        // new owner) is the same foothold as a rewrite. One that only takes
        // power away (`chmod u-s`, a hardening step) is recorded, not
        // killed.
        let reasoning = match fe.op {
            FimOp::Modified => {
                "System binary modified — supply-chain / persistence indicator".to_string()
            }
            FimOp::AttrChanged => {
                let attrs = fe.attrs.filter(|a| a.grants_privilege())?;
                format!(
                    "System binary permissions changed: {} — privilege-escalation / \
                     persistence indicator",
                    attrs.describe()
                )
            }
            _ => return None,
        };
        // Lot 352: a module tree under `/usr/lib/` is NN-L-FIM-008's ground
        // (the file-open sensor names it so on a merged-`/usr` system)
        if !starts_with_any(&fe.path, SYSTEM_BINARY_PREFIXES) || in_kmod_tree(&fe.path) {
            return None;
        }
        // BUG-73: NN-L-FIM-009's audit record, not a kill
        if fe.op == FimOp::Modified
            && own_unit_under_open_window::<H>(&fe.path, &self.installer_override)
        {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcessTree,
            Severity::Critical,
            &reasoning,
        ))
    }
}

// ── NN-L-FIM-002 — new SUID-root binary appeared ───────────────────

/// `Linked` op whose destination is in a user-writable directory: a
/// watched inode (`inode_link` reports a link only when its source is
/// watched — a SUID-root system binary) given a name where an
/// unprivileged user controls it, the §13 Q2 hardlink-evasion path.
/// Critical, the process tree killed.
///
/// External audit FIMR-006: a `Created` op there is recorded, not killed.
/// It comes from the hook on the watched DIRECTORY, and the shipped
/// `fim-paths.v1` tells operators to watch `/home/<user>/…` profile paths:
/// every temporary file a browser, GnuPG or an SDK wrote there killed its
/// process tree and put the host in COMBAT. The kernel hook carries no mode
/// bits, so a new SUID file cannot be told from any other file here; a
/// SUID bit set afterwards is a `chmod` — Modified, NN-L-FIM-001's and the
/// capability rules' ground.
pub struct NnLFim002NewSuidBinary;

impl Rule for NnLFim002NewSuidBinary {
    fn id(&self) -> &'static str {
        "NN-L-FIM-002_NewSuidBinary"
    }
    fn name(&self) -> &'static str {
        "New SUID-root binary appeared in user-writable dir"
    }
    fn category(&self) -> &'static str {
        "fim_evasion"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::PrivilegeEscalation, "T1548.001")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if !matches!(fe.op, FimOp::Created | FimOp::Linked) {
            return None;
        }
        // Lot 352 (pre-alpha Phase 4): a link made to a watched file names
        // the NEW link in `dest_path` (the kernel's walk of its dentries) —
        // `path` is the watched source (`/usr/bin/passwd`), never in a
        // user-writable directory. A link INTO a watched directory names
        // it in `path`, as before.
        let at = match (fe.op, fe.dest_path.as_deref()) {
            (FimOp::Linked, Some(dest)) => dest,
            _ => fe.path.as_str(),
        };
        let cut = at != fe.path && at.starts_with(nn_model::path_text::CUT_MARK);
        if !cut && !is_user_writable(link_judged_at(at)) {
            return None;
        }
        if fe.op == FimOp::Created {
            return Some(fim_verdict(
                self,
                fe,
                ResponseAction::Log,
                Severity::Medium,
                "File created in a watched user-writable directory — recorded (a \
                 hardlink of a watched binary is the kill case, §13 Q2)",
            ));
        }
        if cut {
            // the walk ended before a filesystem root (a link more than
            // `OPEN_PATH_SLOTS` directories deep): where it is is not
            // known, and no package or tool links a SUID-root binary there
            return Some(fim_verdict(
                self,
                fe,
                ResponseAction::KillProcessTree,
                Severity::Critical,
                &format!(
                    "Watched inode hardlinked deeper than the kernel's walk ({}) — its \
                     directory not known, judged as user-writable (SUID evasion path, §13 Q2)",
                    nn_model::log_escape::Escaped(at)
                ),
            ));
        }
        if at != fe.path {
            return Some(fim_verdict(
                self,
                fe,
                ResponseAction::KillProcessTree,
                Severity::Critical,
                &format!(
                    "Watched inode hardlinked into a user-writable dir ({}) — SUID evasion \
                     path (§13 Q2)",
                    nn_model::log_escape::Escaped(at)
                ),
            ));
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcessTree,
            Severity::Critical,
            "Watched inode hardlinked into a user-writable dir — SUID evasion path \
             (§13 Q2)",
        ))
    }
}

// ── NN-L-FIM-003 — sensitive config modified ───────────────────────

/// Modification of `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`,
/// `/etc/ssh/sshd_config`, or the relevant `/etc/pam.d/`
/// entries. High severity (any legitimate user-management
/// operation goes through these paths — operator wants to know
/// even when the change is sanctioned).
pub struct NnLFim003SensitiveConfigModified;

impl Rule for NnLFim003SensitiveConfigModified {
    fn id(&self) -> &'static str {
        "NN-L-FIM-003_SensitiveConfigModified"
    }
    fn name(&self) -> &'static str {
        "Sensitive config modified"
    }
    fn category(&self) -> &'static str {
        "fim_credential_access"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[
            AttackRef::new(Tactic::Persistence, "T1098"),
            AttackRef::new(Tactic::Persistence, "T1136.001"),
            AttackRef::new(Tactic::Persistence, "T1556.003"),
            AttackRef::new(Tactic::PrivilegeEscalation, "T1548.003"),
        ];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        // Wave 2 (TST-004): `chmod o+r /etc/shadow` exposes every hash
        // without touching a byte; a new owner can rewrite the file later.
        let reasoning = match fe.op {
            FimOp::Modified => "Sensitive system config modified".to_string(),
            FimOp::AttrChanged => {
                let attrs = fe
                    .attrs
                    .filter(|a| a.grants_privilege() || a.exposes_content())?;
                format!(
                    "Sensitive system config permissions changed: {}",
                    attrs.describe()
                )
            }
            _ => return None,
        };
        if !SENSITIVE_CONFIG_EXACT.iter().any(|p| fe.path == *p) {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcess,
            Severity::High,
            &reasoning,
        ))
    }
}

// ── NN-L-FIM-004 — authorized_keys modified ────────────────────────

/// Modification of any `.ssh/authorized_keys` file (root's,
/// per-user). High severity — this is the canonical SSH
/// backdoor persistence mechanism (MITRE T1098.004).
pub struct NnLFim004AuthorizedKeysModified;

impl Rule for NnLFim004AuthorizedKeysModified {
    fn id(&self) -> &'static str {
        "NN-L-FIM-004_AuthorizedKeysModified"
    }
    fn name(&self) -> &'static str {
        "SSH authorized_keys modified"
    }
    fn category(&self) -> &'static str {
        "fim_persistence"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::Persistence, "T1098.004")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        // Wave 2 (TST-004): a key file handed to another owner, or made
        // writable by group or others, is ready for someone else's key.
        match fe.op {
            // A key file that appears in a watched directory is a new
            // key as much as an edited one is.
            FimOp::Modified | FimOp::Created => {}
            FimOp::AttrChanged if fe.attrs.is_some_and(|a| a.grants_privilege()) => {}
            _ => return None,
        }
        // External audit FIMR-007: sshd reads `.ssh/authorized_keys2` too
        // — its built-in `AuthorizedKeysFile` is `.ssh/authorized_keys
        // .ssh/authorized_keys2`, which Debian and Ubuntu leave in place —
        // and the shipped watch list covers `/etc/ssh/authorized_keys`.
        // Whole-component matches, so `authorized_keys2.bak` or a directory
        // whose name merely contains the string do not match.
        if !is_authorized_keys_path(&fe.path) {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcess,
            Severity::High,
            "SSH authorized_keys modified — backdoor persistence indicator",
        ))
    }
}

/// A file sshd reads public keys from: `~/.ssh/authorized_keys`,
/// `~/.ssh/authorized_keys2`, `/etc/ssh/authorized_keys`, or one under
/// `/etc/ssh/authorized_keys/` (the `%u` form).
fn is_authorized_keys_path(path: &str) -> bool {
    path.ends_with("/.ssh/authorized_keys")
        || path.ends_with("/.ssh/authorized_keys2")
        || path == "/etc/ssh/authorized_keys"
        || path
            .strip_prefix("/etc/ssh/authorized_keys/")
            .is_some_and(|leaf| !leaf.is_empty() && !leaf.contains('/'))
}

// ── NN-L-FIM-005 — log file truncated ──────────────────────────────

/// Modification of a `/var/log/` or `/var/audit/` file where
/// the new SHA differs AND the file SHRUNK (post-mod size <
/// baseline size). High severity; **action: log only** — many
/// legit operators truncate logs (logrotate, manual cleanup),
/// killing the modifier (often `logrotate`) is the wrong
/// response. The audit chain captures the event so an
/// investigator can see "log /var/log/auth.log shrunk from
/// 4 MB to 0 at T by uid=… pid=… comm=…".
///
/// Fires on any `Modified` op against these paths and lets the
/// operator distinguish real tampering via the drift log's
/// `baseline_sha256` + `new_sha256` fields, EXCEPT for the one
/// high-volume false positive carved out below.
///
/// ## FP-1 carve-out — rsyslogd's own log appends
///
/// `rsyslogd` appends to `/var/log/{syslog,kern,auth}.log` (and
/// friends) continuously; under the old "fire on *any* Modified"
/// rule that tripped NN-L-FIM-005 on every flush. The carve-out
/// suppresses the verdict ONLY when ALL three hold — anything else
/// still fires (action: Log):
///   (a) the writer's `/proc/<pid>/exe` is the rsyslog daemon
///       ([`RSYSLOGD_EXES`]) — kernel-resolved, not `comm`;
///   (b) the writer's uid is the `syslog` system user
///       ([`Self::syslog_uid`], resolved once at construction);
///   (c) the file GREW (`new_size > baseline_size`) — an append.
///       A shrink/truncation, or unknown sizes, is NOT exempted.
///
/// Lot 344: or (a) and the kernel's record that every write since the
/// file's last record was an `O_APPEND` write by rsyslogd alone
/// ([`FimEvent::appends_only`]), whatever its uid (Debian's packaged
/// rsyslogd runs as root), when the file grew — or, for a size read
/// smaller, when the kernel also saw ANOTHER process truncate the file by a
/// setattr while those writes were pending and the drain read that
/// truncation's own record ([`FimEvent::truncated_by_another`]:
/// `logrotate`'s `copytruncate`). The review of #554 (F1): an `O_APPEND`
/// write alone proves no append — `fallocate(FALLOC_FL_COLLAPSE_RANGE)` on
/// an `O_APPEND` file removes a range through the same write check, with no
/// setattr; a shrink nothing else explains is judged as before.
///
/// Lot 350 (F2-1): or (a), the kernel's record of its appends and a read
/// that finds the very bytes the drain read for the file's previous record
/// ([`FimEvent::unchanged_since_read`]): the drain's own re-hash of a log
/// rsyslogd holds open closes it and so emits rsyslogd's pending appends,
/// already measured — a fresh install's baseline read `/var/log/syslog`,
/// and the next record read "no growth".
///
/// The audit daemon's appends to its own log directory are exempt on the
/// same kernel record ([`AUDITD_EXES`]; EL9's auditd at the agent's start).
///
/// So a non-rsyslogd writer, a uid mismatch, OR a truncation on a
/// log path all still raise the verdict. Sizes ride on the
/// `FimEvent` from the drain's re-hash (`new_size`) and the
/// diverged baseline (`baseline_size`); the rule stays a pure
/// function of the event (no `/proc` reads here — that resolution
/// happens upstream in the drain).
///
/// ## FP-6 carve-out — binary login-record logs
///
/// `/var/log/{wtmp,lastlog,btmp}` fall in this rule's `/var/log`
/// scope but are owned by the login-aware rules NN-L-FIM-018/019,
/// which fire ONLY when a NON-login process rewrites them. A normal
/// login writes these via PAM / `login` every session — not a
/// truncation, yet a `Modified` op on a `/var/log` path, so under the
/// bare scope match this rule tripped its High verdict on every admin
/// login. Those three exact paths ([`LASTLOG_PATHS`] ∪
/// [`WTMP_BTMP_PATHS`]) are therefore deferred entirely to -018/-019;
/// a real wipe is a non-login writer on them and is still caught
/// there. Coverage of the rest of `/var/log` is unchanged.
pub struct NnLFim005LogTruncated {
    /// uid of the `syslog` system user, resolved once when the
    /// engine is built (a `/etc/passwd` parse — see
    /// [`resolve_uid_by_name`]). `None` on a host with no `syslog`
    /// user: the rsyslogd-append carve-out then never applies and
    /// the rule fires as before (fail toward alerting).
    syslog_uid: Option<u32>,
}

impl NnLFim005LogTruncated {
    /// Build the rule with the host's resolved `syslog` uid (or
    /// `None` if absent / unresolved). [`fim_rules`] passes the
    /// live value; tests pass a fixture uid.
    pub fn new(syslog_uid: Option<u32>) -> Self {
        Self { syslog_uid }
    }

    /// True iff this Modified-on-log-path event is rsyslogd's own
    /// routine append — the FP-1 carve-out (a) ∧ (b) ∧ (c), or (a) and
    /// the kernel's record of its appends (lot 344; the review of #554).
    /// Pure;
    /// reads only `FimEvent` fields populated upstream by the drain.
    fn is_rsyslogd_append(&self, fe: &FimEvent) -> bool {
        // (a) writer exe is the rsyslog daemon (exact, kernel-resolved), or
        // the audit daemon on its own log directory.
        let exe_match = fe.modifier_exe.as_deref().is_some_and(|exe| {
            RSYSLOGD_EXES.contains(&exe)
                || (AUDITD_EXES.contains(&exe) && fe.path.starts_with(AUDIT_LOG_DIR))
        });
        // (b) writer uid is the syslog system user.
        let uid_match = self
            .syslog_uid
            .is_some_and(|syslog| fe.modifier_uid == syslog);
        // (c) the file grew — an append, not a truncation. Unknown
        // sizes on either side fail this check (→ rule still fires).
        let grew = matches!(
            (fe.new_size, fe.baseline_size),
            (Some(new), Some(base)) if new > base
        );
        // Lot 344: or the kernel's record says every write since the
        // file's last record was an `O_APPEND` write by this writer alone
        // (`FimEvent::appends_only`) — needing no uid: Debian's packaged
        // rsyslogd runs as root (no `syslog` user), and what rsyslogd
        // appends any local process can have it append (`logger`). The
        // review of #554 (F1): that record proves no append —
        // `fallocate(FALLOC_FL_COLLAPSE_RANGE)` on an `O_APPEND` file
        // shrinks it through the same write check, with no setattr, and a
        // pid reused lent rsyslogd's image to another writer's record (the
        // drain now reads `/proc` for the writer's start only). So a growth,
        // or a size read smaller that ANOTHER process's truncation explains
        // (`FimEvent::truncated_by_another`: the kernel saw that setattr
        // while the writes were pending, and the drain read its own record
        // — `logrotate`'s `copytruncate`, judged there with its writer).
        // Lot 350 (F2-1): or its appends were already in the content the
        // file's previous record was judged on — the drain read the very
        // same bytes then and now (`FimEvent::unchanged_since_read`: its
        // re-hash, or the start's baseline, closed the log and emitted the
        // record of appends it had just read; at a fresh install the size
        // read "no growth", High). Never by itself: the kernel's record that
        // every write of this record was an `O_APPEND` write by rsyslogd
        // alone, and the daemon's image, are still needed.
        let read_already = fe.unchanged_since_read
            && matches!((fe.new_size, fe.baseline_size), (Some(new), Some(base)) if new == base);
        let appended = fe.appends_only && (grew || fe.truncated_by_another || read_already);
        exe_match && ((uid_match && grew) || appended)
    }
}

impl Rule for NnLFim005LogTruncated {
    fn id(&self) -> &'static str {
        "NN-L-FIM-005_LogTruncated"
    }
    fn name(&self) -> &'static str {
        "Log file modified (truncation suspect)"
    }
    fn category(&self) -> &'static str {
        "fim_defense_evasion"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::DefenseImpairment, "T1685.006")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if fe.op != FimOp::Modified {
            return None;
        }
        if !starts_with_any(&fe.path, LOG_ROOT_PREFIXES) {
            return None;
        }
        // FP-6: the binary login-record logs (wtmp/lastlog/btmp) sit in
        // the /var/log scope but are owned by the login-aware rules
        // NN-L-FIM-018/019 (they fire only on a non-login writer). A
        // normal login rewrites these every session — not a truncation —
        // so defer those three exact paths entirely; a real wipe is a
        // non-login writer there and is still caught by -018/-019.
        if LASTLOG_PATHS
            .iter()
            .chain(WTMP_BTMP_PATHS.iter())
            .any(|p| fe.path == *p)
        {
            return None;
        }
        // FP-1: rsyslogd's own appends are not tampering — suppress.
        if self.is_rsyslogd_append(fe) {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::Log,
            Severity::High,
            "Log file modified — possible truncation / log-tampering",
        ))
    }
}

// ── NN-L-FIM-006 — operator-installed binary modified ──────────────

/// Modification of files under `/usr/local/bin/`,
/// `/usr/local/sbin/`, or `/opt/`. Medium severity — most
/// modifications here are legitimate operator-installed
/// software upgrades, but unexpected changes are worth
/// surfacing for review.
pub struct NnLFim006OperatorBinaryModified;

impl Rule for NnLFim006OperatorBinaryModified {
    fn id(&self) -> &'static str {
        "NN-L-FIM-006_OperatorBinaryModified"
    }
    fn name(&self) -> &'static str {
        "Operator-installed binary modified"
    }
    fn category(&self) -> &'static str {
        "fim_supply_chain"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::Persistence, "T1554")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if fe.op != FimOp::Modified {
            return None;
        }
        if !starts_with_any(&fe.path, OPERATOR_BIN_PREFIXES) {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::Log,
            Severity::Medium,
            "Operator-installed binary modified",
        ))
    }
}

// ── NN-L-FIM-007 — cron drop-in created ────────────────────────────

/// FP-3 coalescing window for ONE logical cron edit. 2 s comfortably
/// spans the multi-syscall op-sequence of a single `crontab` install /
/// atomic editor save (create + content writes + setattr, all µs
/// apart) while staying far below the cadence of any plausible distinct
/// operator edit of the same file.
const CRON_DEDUP_WINDOW_NS: u64 = 2_000_000_000;

/// Normalize a cron path to its dedup *bucket* — the [`CRON_DROPIN_PATHS`]
/// root it falls under, trailing slash trimmed (`/var/spool/cron`,
/// `/etc/cron.d`, `/etc/crontab`, …). Returns `None` for a non-cron path,
/// so this doubles as the rule's path-match check. The bucket is
/// `&'static str` (it IS the matched root), so the key never allocates.
///
/// External audit NN-AUD-288 (FIMR-014): a directory entry (it ends in
/// `/`) covers what lies below it; a file entry (`/etc/crontab`) only
/// itself. `/etc/crontab.bak` matched the file's prefix, fired the rule
/// and shared the real crontab's bucket.
fn cron_dedup_bucket(path: &str) -> Option<&'static str> {
    CRON_DROPIN_PATHS
        .iter()
        .copied()
        .find(|root| {
            if root.ends_with('/') {
                path.starts_with(root)
            } else {
                path == *root
            }
        })
        .map(|root| root.strip_suffix('/').unwrap_or(root))
}

/// External audit NN-AUD-285: the most fires [`CronEditWindow`] remembers
/// at once. Beyond, the oldest is forgotten: a later event of its edit
/// fires again (toward detection).
const CRON_FIRES_MAX: usize = 1024;

/// One NN-L-FIM-007 verdict fired, as [`CronEditWindow`] remembers it.
#[derive(Debug)]
struct CronFire {
    pid: u32,
    bucket: &'static str,
    fired_ns: u64,
    path: String,
    /// The file it is about: the event's own, or — fired without one —
    /// the first one a later event names for it.
    file: Option<InodeKey>,
    /// A watched directory's own event.
    dir: bool,
}

/// FP-4 dedup state for NN-L-FIM-007, keyed on the file (external audit
/// NN-AUD-285, FIMR-011). A single `crontab -e` (or an editor's atomic save
/// of `/etc/crontab`) is atomic yet drives the kernel FIM hooks several
/// times across the THREE distinct paths of one logical edit — the temp
/// file, the renamed-into-place crontab, and the spool directory itself —
/// so the drain emits ~6 `Event::Fim`s for one persistence event. Keying
/// on `(pid, directory bucket)` collapsed them, and with them every other
/// drop-in the same process wrote within the window: a second
/// `/etc/cron.d/job-b` drew no verdict. The edit is now told by the file
/// ([`FimEvent::file_key`]): the temporary file renamed into place keeps
/// its inode, two drop-ins are two inodes, whatever their names.
///
/// Within [`CRON_DEDUP_WINDOW_NS`] of a fire for the same `(pid, bucket)`:
/// - an event naming a file already fired for is part of that edit;
/// - a watched directory's own event ([`FimEvent::is_dir`]) is part of the
///   edit that changed it;
/// - an event naming a new file is part of an edit fired without one when
///   it is on that fire's path, or when the file was moved in
///   ([`FimEvent::moved_in`]: the drain could not read the temporary file
///   before it was renamed on);
/// - an event whose file the drain could not tell is part of an edit on
///   the same path, or, moved in, of any edit (the rename had not landed
///   when the drain looked);
/// - anything else fires: a new file created under a new name, by the same
///   process, is a new drop-in.
///
/// The window is anchored on the FIRE (a suppressed repeat does NOT extend
/// it), so a sustained drip still surfaces roughly every window.
///
/// Stateful-rule precedent: mirrors NN-L-NET-005's
/// [`DnsBurstWindow`](crate::decision::rules::net::DnsBurstWindow) —
/// `&mut self` behind an `Arc<Mutex<_>>`, clocked by the event-carried
/// `timestamp_ns` (no syscall clock, so the rule stays a pure function
/// of the event + its own state).
#[derive(Debug, Default)]
pub struct CronEditWindow {
    fires: VecDeque<CronFire>,
}

impl CronEditWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the cron event `fe`, in `bucket`, and report whether
    /// NN-L-FIM-007 should FIRE for it (see [`CronEditWindow`]). Fires
    /// older than the window are dropped on every call, so in steady state
    /// (cron writes are rare) the window is empty.
    pub fn observe(&mut self, fe: &FimEvent, bucket: &'static str) -> bool {
        let ts_ns = fe.timestamp_ns;
        self.fires
            .retain(|f| ts_ns.saturating_sub(f.fired_ns) < CRON_DEDUP_WINDOW_NS);
        let pid = fe.modifier_pid;
        let mut same = self
            .fires
            .iter_mut()
            .filter(|f| f.pid == pid && f.bucket == bucket)
            .peekable();
        let part_of_an_edit = if same.peek().is_none() {
            false
        } else if fe.is_dir {
            true
        } else if let Some(file) = fe.file_key {
            let mut fires: Vec<&mut CronFire> = same.collect();
            if fires.iter().any(|f| f.file == Some(file)) {
                true
            } else if let Some(open) = fires
                .iter_mut()
                .find(|f| !f.dir && f.file.is_none() && (f.path == fe.path || fe.moved_in))
            {
                open.file = Some(file);
                true
            } else {
                false
            }
        } else {
            let moved_in = fe.moved_in;
            same.any(|f| moved_in || f.path == fe.path)
        };
        if part_of_an_edit {
            return false;
        }
        if self.fires.len() >= CRON_FIRES_MAX {
            self.fires.pop_front();
        }
        self.fires.push_back(CronFire {
            pid,
            bucket,
            fired_ns: ts_ns,
            path: fe.path.clone(),
            file: fe.file_key,
            dir: fe.is_dir,
        });
        true
    }
}

/// `Created` op against any of the cron drop-in roots. High
/// severity — MITRE T1053.003 (Cron) is the canonical
/// scheduled-task persistence vector. Includes
/// `/etc/crontab` as an exact-match path (NN-AUD-288: equality, not a
/// prefix).
///
/// FP-3 dedup: a single logical crontab edit drives the FIM hooks
/// several times (create + writes + setattr), which previously raised ~6
/// identical KillProcess verdicts. The rule holds a [`CronEditWindow`] and
/// fires ONCE per edit — per file, NN-AUD-285 — within
/// [`CRON_DEDUP_WINDOW_NS`]; distinct files, pids and cron directories,
/// and the same file after the window, still fire.
pub struct NnLFim007CronDropInCreated {
    dedup: Arc<Mutex<CronEditWindow>>,
}

impl NnLFim007CronDropInCreated {
    /// Build with a caller-supplied dedup window (symmetry with the
    /// NN-L-NET stateful-rule factories; lets a test share / inspect it).
    pub fn new(dedup: Arc<Mutex<CronEditWindow>>) -> Self {
        Self { dedup }
    }

    /// Convenience: allocate a fresh, rule-private dedup window. Used by
    /// [`fim_rules`] (one window per engine) and the unit tests.
    pub fn with_fresh_window() -> Self {
        Self::new(Arc::new(Mutex::new(CronEditWindow::new())))
    }
}

impl Rule for NnLFim007CronDropInCreated {
    fn id(&self) -> &'static str {
        "NN-L-FIM-007_CronDropInCreated"
    }
    fn name(&self) -> &'static str {
        "Cron drop-in created"
    }
    fn category(&self) -> &'static str {
        "fim_persistence"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::Persistence, "T1053.003")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        // Either Created (new drop-in file) OR Modified
        // (crontab edited in-place). Both signal a persistence
        // event.
        if !matches!(fe.op, FimOp::Created | FimOp::Modified) {
            return None;
        }
        let bucket = cron_dedup_bucket(&fe.path)?;
        // FP-4: collapse the multi-FIM-op burst of ONE logical edit into a
        // single verdict. A crontab install is atomic but touches three
        // distinct paths — temp file, renamed-into-place crontab, and the
        // spool directory. NN-AUD-285: one edit is one file (the temporary
        // file renamed into place keeps its inode); a second drop-in by the
        // same process is a second file and fires.
        if !self.dedup.lock().observe(fe, bucket) {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcess,
            Severity::High,
            "Cron drop-in created or modified — persistence indicator",
        ))
    }
}

// ── NN-L-FIM-008 — kernel module file modified ─────────────────────

/// Creation or modification of any file under `/lib/modules/`.
/// Critical — a dropped or modified kernel module is a rootkit-class
/// compromise (MITRE T1014 Rootkit + T1547.006 Boot/Logon Autostart
/// Execution: Kernel Modules). BUG-022: the `Created` arm is what
/// catches a NEW `.ko` dropped into a watched modules dir — the child
/// leaf is now reconstructed so the `/lib/modules/` prefix matches.
pub struct NnLFim008KernelModuleModified;

impl Rule for NnLFim008KernelModuleModified {
    fn id(&self) -> &'static str {
        "NN-L-FIM-008_KernelModuleModified"
    }
    fn name(&self) -> &'static str {
        "Kernel module file modified"
    }
    fn category(&self) -> &'static str {
        "fim_rootkit"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[
            AttackRef::new(Tactic::Persistence, "T1547.006"),
            AttackRef::new(Tactic::Stealth, "T1014"),
        ];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if !matches!(fe.op, FimOp::Created | FimOp::Modified) {
            return None;
        }
        // Lot 352: the whole tree, at any depth (`/lib/modules/$(uname
        // -r)/x.ko`, on a merged-`/usr` system `/usr/lib/modules/…`)
        if !in_kmod_tree(&fe.path) {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcessTree,
            Severity::Critical,
            "Kernel module file created or modified — rootkit indicator",
        ))
    }
}

// ── NN-L-FIM-009 — systemd unit file dropped/modified ──────────────

/// §15.1: `path` is one of the agent's OWN unit files ([`OWN_SYSTEMD_UNITS`])
/// or a drop-in of them, and a trusted-installer window is OPEN — the
/// authorised upgrade NN-L-FIM-009 records at Log/Low. Lot 299 (BUG-73):
/// the one condition NN-L-FIM-009 and NN-L-FIM-001 read, so the record and
/// the absence of a kill never part. The override read is pure (an atomic
/// load and a deadline compare).
fn own_unit_under_open_window<H: PostureAgent>(path: &str, window: &H::InstallerWindow) -> bool {
    (OWN_SYSTEMD_UNITS.contains(&path) || is_own_unit_dropin(path))
        && H::installer_window_open(window)
}

/// `Created` or `Modified` op against any systemd unit
/// directory. High severity — MITRE T1543.002 (Systemd
/// Service) is a persistence vector second only to cron in
/// prevalence.
///
/// ## FIM-009 self-upgrade downgrade (§15.1)
///
/// When a trusted-installer window is OPEN
/// (the agent's `TrustedInstallerOverride::is_window_open`), a write to the
/// agent's OWN units ([`OWN_SYSTEMD_UNITS`]) is an authorised in-place
/// upgrade: the verdict is DOWNGRADED from `KillProcess`/High to an
/// audit-level `Log`/Low — recorded, never silenced. The scope is
/// tight: a write to ANY OTHER unit path still trips the kill even
/// inside a window, and once the window closes (TTL / boot) our own
/// units trip the kill again. The override read is pure (an atomic load
/// and a deadline compare, no I/O), so the rule stays a pure function of
/// the event plus the shared state — the same discipline as the FP carve-outs.
pub struct NnLFim009SystemdUnitDropped<H: PostureAgent> {
    installer_override: Arc<H::InstallerWindow>,
}

impl<H: PostureAgent> NnLFim009SystemdUnitDropped<H> {
    /// Build with the shared trusted-installer override. [`fim_rules`]
    /// passes the live handle; the default/test rule sets pass the
    /// agent's `TrustedInstallerOverride::inert_arc` (never armed → the
    /// rule behaves exactly as it did before §15.1).
    pub fn new(installer_override: Arc<H::InstallerWindow>) -> Self {
        Self { installer_override }
    }
}

impl<H: PostureAgent> Rule for NnLFim009SystemdUnitDropped<H> {
    fn id(&self) -> &'static str {
        "NN-L-FIM-009_SystemdUnitDropped"
    }
    fn name(&self) -> &'static str {
        "Systemd unit file dropped or modified"
    }
    fn category(&self) -> &'static str {
        "fim_persistence"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::Persistence, "T1543.002")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if !matches!(fe.op, FimOp::Created | FimOp::Modified) {
            return None;
        }
        if !starts_with_any(&fe.path, SYSTEMD_UNIT_PREFIXES) {
            return None;
        }
        // §15.1: inside an OPEN trusted-installer window, a write to the
        // agent's OWN unit files is an authorised upgrade — downgrade to
        // an audit Log (recorded, not silenced). Lot 273d (round 17's
        // C111): and to a drop-in of our units — the operator's
        // configuration, which the window's close judges (`own_dropins`).
        // Tight scope: any other unit or drop-in, or ours with no open
        // window, still trip the kill.
        if own_unit_under_open_window::<H>(&fe.path, &self.installer_override) {
            return Some(fim_verdict(
                self,
                fe,
                ResponseAction::Log,
                Severity::Low,
                "Systemd unit file written under an OPEN trusted-installer window \
                 (agent's own unit) — authorised in-place upgrade, audit-only",
            ));
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcess,
            Severity::High,
            "Systemd unit file dropped or modified — persistence indicator",
        ))
    }
}

// ── NN-L-FIM-010 — ransomware extension rename (C5.1) ──────────────

/// Curated list of file extensions strongly indicative of
/// ransomware-driven file rename (the classic "encrypt + rename
/// to a marker extension" loop). Port of the legacy M14.4
/// NN-L-FIM-001 rule into the new C5 architecture.
///
/// MUST stay extension-only (e.g. `.locked`, never `.lock`) so
/// legitimate `.lock` PID files in `/var/run/`, `/run/`, `/tmp/`
/// don't match. Match policy is `ends_with(".<ext>")` (the leading
/// dot is part of the check) so a file literally named "locked"
/// or "encrypted" doesn't false-positive either.
///
/// Curated, not exhaustive — operators with a known ransomware
/// strain in their threat model add to this list via a future
/// `fim-ransomware-extensions.local` override (V1.1). The V1.0
/// list covers the most-prevalent strains seen in EDR
/// telemetry per the legacy M14.4 commit + recent IR reports.
const RANSOMWARE_EXTENSIONS: &[&str] = &[
    // Generic ransomware markers (most-common file extensions
    // after the encrypt loop).
    ".crypted",
    ".locked",
    ".encrypted",
    ".crypto",
    ".crypt",
    ".vault",
    ".crinf",
    ".ezz",
    ".exx",
    ".xyz",
    ".ttt",
    ".micro",
    ".xxx",
    // Strain-specific markers (named-attribution).
    ".ryk",      // Ryuk
    ".wannacry", // WannaCry
    ".wcry",     // WannaCry (alt)
    ".conti",    // Conti
    ".lockbit",  // LockBit
    ".blackcat", // ALPHV/BlackCat
];

/// One of the [`RANSOMWARE_EXTENSIONS`] ends `path`, in any case. External
/// audit NN-AUD-287 (FIMR-013): the list is lowercase, and `.LOCKED` or
/// `.Crypted` went unmatched. Compared on bytes: the extensions are ASCII.
pub(crate) fn has_ransomware_extension(path: &str) -> bool {
    let path = path.as_bytes();
    RANSOMWARE_EXTENSIONS.iter().any(|ext| {
        path.len() >= ext.len()
            && path[path.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes())
    })
}

/// Lab PR 225: one rename NN-L-FIM-010 judged — its new path, renamer,
/// time and which of its two records it was (`moved_in`).
type Fim010Seen = (String, u32, u64, bool);

const FIM010_DEDUP_NS: u64 = 2_000_000_000;
const FIM010_RECENT_CAP: usize = 64;

/// `true` when the other record of the same rename — to `path` by `pid`
/// around `ts`, the watched file's `Renamed` or the watched directory's
/// moved-in `Created` — was already judged; records this one otherwise.
/// `recent`: the renames the rule judged in the last [`FIM010_DEDUP_NS`]
/// (lab PR 249: the rule's own, it was a process-wide list that two engines
/// — two parallel replays, two tests — shared).
///
/// `register = false` checks without recording: a moved-in record whose
/// kill is held must not suppress the watched file's own `Renamed`, which
/// kills as it did before lab PR 225.
fn fim010_seen(
    recent: &parking_lot::Mutex<std::collections::VecDeque<Fim010Seen>>,
    path: &str,
    pid: u32,
    ts: u64,
    moved_in: bool,
    register: bool,
) -> bool {
    let mut recent = recent.lock();
    if recent.iter().any(|(p, q, t, m)| {
        p == path && *q == pid && *m != moved_in && t.abs_diff(ts) <= FIM010_DEDUP_NS
    }) {
        return true;
    }
    if !register {
        return false;
    }
    if recent.len() >= FIM010_RECENT_CAP {
        recent.pop_front();
    }
    recent.push_back((path.to_string(), pid, ts, moved_in));
    false
}

/// Ransomware extension rename per legacy M14.4 NN-L-FIM-001,
/// restored into the C5 architecture as NN-L-FIM-010.
///
/// Detection: `FimOp::Renamed` event whose path ends with one
/// of the [`RANSOMWARE_EXTENSIONS`]. Critical severity (MITRE
/// T1486 Data Encrypted for Impact); response is
/// `KillProcessTree` of the modifier — the ransomware loop is
/// running and we want to stop it before it traverses more of
/// the filesystem. Never throttled by §6.5 rate limiter per
/// Q4 lock-in (Critical tier).
///
/// **False-positive guards (asserted in tests):**
/// - `.lock` PID files in `/var/run/`, `/run/`, `/tmp/` — NOT
///   in the extension list (we match `.locked` not `.lock`).
/// - `.tmp`, `.bak`, `.swp`, `.swo`, `.bup` — editor + admin
///   convention; never in the list.
/// - Caller in `PROTECTED_PIDS` — already filtered by the C2
///   BPF program's `should_emit` (PHASE_D_002-symmetric
///   `caller_is_in_family` check); FIM events that reach the
///   rule layer have already been screened.
#[derive(Default)]
pub struct NnLFim010RansomwareExtensionRename {
    /// Lab PR 225: the renames judged in the last [`FIM010_DEDUP_NS`] (one
    /// verdict per rename); lab PR 249: this rule's own.
    recent: parking_lot::Mutex<std::collections::VecDeque<Fim010Seen>>,
}

impl Rule for NnLFim010RansomwareExtensionRename {
    fn id(&self) -> &'static str {
        "NN-L-FIM-010_RansomwareExtensionRename"
    }
    fn name(&self) -> &'static str {
        "Ransomware extension rename"
    }
    fn category(&self) -> &'static str {
        "fim_impact_ransomware"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::Impact, "T1486")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        // Lab PR 225: a file renamed INTO a watched directory reaches the
        // rules as `Created` with `moved_in` (BUG-022's normalisation): the
        // rename of `x` to `x.locked` inside a watched data directory never
        // matched, since only `Renamed` was looked at.
        let moved_in = fe.op == FimOp::Created && fe.moved_in;
        if fe.op != FimOp::Renamed && !moved_in {
            return None;
        }
        // Polish #3: check the DEST path (canonical ransomware
        // case: watched `<doc>.docx` renamed to `<doc>.docx.crypted`
        // — `fe.path` is still the source watched path, `fe.dest_path`
        // carries the new name once C8's drain resolved it). The
        // src-side check stays as the fallback (symmetric edge:
        // a watched `<doc>.crypted` being renamed away by the
        // operator — rare but consistent). Lab PR 225: `dest_path` is the
        // file's new path (it was its directory's).
        let dest_match = fe
            .dest_path
            .as_deref()
            .is_some_and(has_ransomware_extension);
        let src_match = has_ransomware_extension(&fe.path);
        if !dest_match && !src_match {
            return None;
        }
        // Lab PR 225: one rename reaches the rule twice when both the file
        // and its directory are watched (the file's `Renamed`, the
        // directory's `Created` of the new name): one verdict.
        let new_path = if moved_in {
            fe.path.as_str()
        } else {
            fe.dest_path.as_deref().unwrap_or(fe.path.as_str())
        };
        // Lab PR 225's moved-in match is new: its kill is held behind the
        // per-rule policy (off by default, a Critical record); the watched
        // file's own rename kills as before.
        let moved_in_kill = crate::decision::response_policy::FIM_010_MOVED_IN_KILL;
        let held = moved_in && !moved_in_kill.on;
        if fim010_seen(
            &self.recent,
            new_path,
            fe.modifier_pid,
            fe.timestamp_ns,
            moved_in,
            !held,
        ) {
            return None;
        }
        // Lab PR 225: the record names the new name.
        let reasoning = format!(
            "Ransomware extension rename — MITRE T1486 (Data Encrypted for Impact); \
             kill the modifier tree to halt the encrypt loop [new name {}]",
            nn_model::log_escape::Escaped(new_path)
        );
        let v = fim_verdict(
            self,
            fe,
            ResponseAction::KillProcessTree,
            Severity::Critical,
            &reasoning,
        );
        Some(if moved_in { moved_in_kill.hold(v) } else { v })
    }
}

// ── NN-L-FIM-011..014 — cloud credentials read (C5.3) ─────────────

/// Substring fragments that identify cloud-credential file
/// paths for the four NN-L-FIM-011..014 rules. Match policy is
/// `path.contains(<fragment>)` — substring rather than prefix
/// so both `/home/<user>/.aws/credentials` AND
/// `/root/.aws/credentials` match the same `/.aws/` fragment.
/// Curated, not exhaustive; operators extend via future
/// `fim-cred-paths.local` (V1.1).
const AWS_CRED_FRAGMENTS: &[&str] = &["/.aws/credentials", "/.aws/config"];
const AZURE_CRED_FRAGMENTS: &[&str] = &["/.azure/"];
const GCP_CRED_FRAGMENTS: &[&str] = &[
    "/.config/gcloud/credentials.db",
    "/.config/gcloud/legacy_credentials/",
    "/.config/gcloud/access_tokens.db",
    "/.config/gcloud/application_default_credentials.json",
];
const DOCKER_CRED_FRAGMENTS: &[&str] =
    &["/.docker/config.json", "/var/lib/docker/credentials.json"];

/// Review 85: each cloud's own client, as [`OwnClient`] names it: an exe
/// or script basename (`.py` dropped), or a runtime tree that only the
/// client installs (`/opt/az/`, the Azure CLI's bundled Python). Matched
/// on what the kernel executed, inside a root-owned system tree, never
/// on `comm`.
const AWS_CLIENTS: &[&str] = &["aws", "aws-cli"];
const AZURE_CLIENTS: &[&str] = &["az", "/opt/az/"];
const GCP_CLIENTS: &[&str] = &["gcloud", "gsutil", "bq"];
const DOCKER_CLIENTS: &[&str] = &["docker", "dockerd", "containerd"];

/// Common shape for the 4 cred-read rules — every rule
/// follows the same op + path-fragment pattern, the cloud's own CLI
/// exempted by [`OwnClient`]. Extracted into a single helper so
/// each rule body stays a 1-line config block.
///
/// External audit NN-AUD-286 (FIMR-012): an open of the file (a read, or
/// a write in place: a write-open always reports `Opened`), and also a
/// change that never opens it — the file replaced by a rename over it
/// (`mv new ~/.aws/credentials`, reported as `Modified`), a truncate by
/// path (`Modified`), a chmod or chown (`AttrChanged`). Those drew no
/// verdict: swapping in an attacker's credentials, or opening the file to
/// every user, went unremarked.
fn evaluate_cred_read(
    rule: &dyn Rule,
    event: &Event,
    path_fragments: &[&str],
    reasoning: &str,
) -> Option<Verdict> {
    let fe = as_fim(event)?;
    if !matches!(fe.op, FimOp::Opened | FimOp::Modified | FimOp::AttrChanged) {
        return None;
    }
    if !path_fragments.iter().any(|f| fe.path.contains(f)) {
        return None;
    }
    // Review 85: the cloud's own CLI is exempted by [`OwnClient`], which
    // reads what the kernel executed; this rule fires for every reader.
    let changed;
    let reasoning = if fe.op == FimOp::Opened {
        reasoning
    } else {
        changed = format!(
            "{reasoning} [the file was changed without being opened ({:?}): replaced by a \
             rename over it, truncated, or its mode or owner changed]",
            fe.op
        );
        changed.as_str()
    };
    Some(fim_verdict(
        rule,
        fe,
        ResponseAction::KillProcess,
        Severity::High,
        reasoning,
    ))
}

/// NN-L-FIM-011 — AWS credentials read by a non-CLI process.
/// MITRE T1552.001 (Unsecured Credentials: Credentials In Files).
pub struct NnLFim011AwsCredsRead;

impl Rule for NnLFim011AwsCredsRead {
    fn id(&self) -> &'static str {
        "NN-L-FIM-011_AwsCredsRead"
    }
    fn name(&self) -> &'static str {
        "AWS credentials read by non-CLI process"
    }
    fn category(&self) -> &'static str {
        "fim_credential_access"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::CredentialAccess, "T1552.001")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        evaluate_cred_read(
            self,
            event,
            AWS_CRED_FRAGMENTS,
            "AWS credentials read by a process other than aws-cli — \
             MITRE T1552.001 indicator",
        )
    }
}

/// NN-L-FIM-012 — Azure credentials read by a non-CLI process.
/// MITRE T1552.001.
pub struct NnLFim012AzureCredsRead;

impl Rule for NnLFim012AzureCredsRead {
    fn id(&self) -> &'static str {
        "NN-L-FIM-012_AzureCredsRead"
    }
    fn name(&self) -> &'static str {
        "Azure credentials read by non-CLI process"
    }
    fn category(&self) -> &'static str {
        "fim_credential_access"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::CredentialAccess, "T1552.001")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        evaluate_cred_read(
            self,
            event,
            AZURE_CRED_FRAGMENTS,
            "Azure credentials read by a process other than az — \
             MITRE T1552.001 indicator",
        )
    }
}

/// NN-L-FIM-013 — GCP credentials read by a non-CLI process.
/// MITRE T1552.001. Covers both the modern credentials.db and
/// the legacy `legacy_credentials/` directory layout.
pub struct NnLFim013GcpCredsRead;

impl Rule for NnLFim013GcpCredsRead {
    fn id(&self) -> &'static str {
        "NN-L-FIM-013_GcpCredsRead"
    }
    fn name(&self) -> &'static str {
        "GCP credentials read by non-CLI process"
    }
    fn category(&self) -> &'static str {
        "fim_credential_access"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::CredentialAccess, "T1552.001")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        evaluate_cred_read(
            self,
            event,
            GCP_CRED_FRAGMENTS,
            "GCP credentials read by a process other than gcloud/gsutil/bq — \
             MITRE T1552.001 indicator",
        )
    }
}

/// NN-L-FIM-014 — Docker registry credentials read by a
/// non-CLI process. MITRE T1552.001. Reads of the config.json
/// (operator-side) or /var/lib/docker/credentials.json (daemon-
/// side) by anything other than `docker`/`dockerd`/`containerd`
/// is a strong credential-theft indicator.
pub struct NnLFim014DockerCredsRead;

impl Rule for NnLFim014DockerCredsRead {
    fn id(&self) -> &'static str {
        "NN-L-FIM-014_DockerCredsRead"
    }
    fn name(&self) -> &'static str {
        "Docker registry credentials read by non-CLI process"
    }
    fn category(&self) -> &'static str {
        "fim_credential_access"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::CredentialAccess, "T1552.001")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        evaluate_cred_read(
            self,
            event,
            DOCKER_CRED_FRAGMENTS,
            "Docker registry creds read by a process other than docker/dockerd/containerd — \
             MITRE T1552.001 indicator",
        )
    }
}

// ════════════════════════════════════════════════════════════════════
// Tappa 10.5 D3 — NN-L-FIM-015..023 (credential stores +
// persistence / defense-evasion surface). Pure path-pattern
// additions over the shipped FIM machinery; each mirrors the
// FIM-001..014 shape (stateless struct + `as_fim` + `fim_verdict`).
// The family allowlist is the `fim-paths.{v1,local}` watched set
// (§13 Q3); per-rule const comm whitelists exempt the legitimate
// application that owns each credential store.
// ════════════════════════════════════════════════════════════════════

// ── D3 path-fragment + comm-whitelist sets ──────────────────────────

/// NN-L-FIM-015: browser stored-credential file fragments. Chrome/
/// Chromium/Edge/Brave keep logins in an SQLite `Login Data`;
/// Firefox in `logins.json` + the NSS key DB `key4.db` (legacy
/// `key3.db` / `signons.sqlite`). Matched with `contains` so the
/// per-user/per-profile prefix is irrelevant.
const BROWSER_CRED_FRAGMENTS: &[&str] = &[
    "/Login Data",
    "logins.json",
    "key4.db",
    "key3.db",
    "signons.sqlite",
];

/// The browsers that legitimately read their own credential store —
/// exempted by [`OwnClient`] so the rule fires on any other process
/// touching the file (the exfil shape).
const BROWSER_CLIENTS: &[&str] = &[
    "chrome",
    "chromium",
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "brave",
    "msedge",
    "opera",
    "vivaldi",
    "vivaldi-bin",
];

/// NN-L-FIM-016: password-manager database fragments — KeePass
/// `*.kdbx` + the `pass` store directory.
const PASSWORD_MANAGER_FRAGMENTS: &[&str] = &[".kdbx", "/.password-store/"];

/// Password managers that legitimately read their own store (KeePass 2
/// runs as `KeePass.exe` under mono; `pass` is a shell script).
const PASSWORD_MANAGER_CLIENTS: &[&str] = &[
    "keepassxc",
    "keepassxc-cli",
    "keepass",
    "keepass2",
    "KeePass.exe",
    "pass",
    "gopass",
];

/// NN-L-FIM-017: GPG keyring directory fragment.
const GPG_KEYRING_FRAGMENTS: &[&str] = &["/.gnupg/"];

/// The GnuPG toolchain that legitimately reads the keyring.
const GPG_CLIENTS: &[&str] = &[
    "gpg",
    "gpg2",
    "gpg-agent",
    "gpgconf",
    "gpgsm",
    "dirmngr",
    "keyboxd",
    "scdaemon",
    "gpg-connect-agent",
];

/// `true` if this FIM event is an access (read or write) of any
/// credential-store path that NN-L-FIM-015/016/017 watch (browser
/// login stores, password-manager DBs, GPG keyrings). Single source
/// of truth for the "credential-store FIM hit" signal — Tappa 10.5
/// D5's NN-L-CHAIN-001 reuses it as the chain precursor so the
/// fragment lists never drift between the FIM rules and the chain.
/// Note: this does NOT apply the per-app comm exemption the FIM
/// rules use — the chain rule wants the precursor recorded for ANY
/// accessor (the correlation with egress is what makes it Critical).
pub fn is_credential_store_access(fe: &FimEvent) -> bool {
    if !matches!(fe.op, FimOp::Opened | FimOp::Modified) {
        return false;
    }
    BROWSER_CRED_FRAGMENTS
        .iter()
        .chain(PASSWORD_MANAGER_FRAGMENTS.iter())
        .chain(GPG_KEYRING_FRAGMENTS.iter())
        .any(|f| fe.path.contains(f))
}

/// External audit FIMR-005: a path one of the Critical rules guards —
/// system binaries (NN-L-FIM-001), kernel modules (008), PAM modules
/// (021), `/etc/ld.so.preload` (022), the anti-tamper baits (024). The
/// drain never throttles a drift on one of them (§6.5, Q4). Built from the
/// rules' own constants, like [`is_credential_path`].
pub fn is_critical_rule_path(path: &str) -> bool {
    SYSTEM_BINARY_PREFIXES.iter().any(|p| path.starts_with(p))
        || in_kmod_tree(path)
        || (path.contains(PAM_MODULE_DIR_FRAGMENT) && path.ends_with(PAM_MODULE_SUFFIX))
        || path == LD_SO_PRELOAD_PATH
        || HONEYPOT_PATHS.contains(&path)
}

/// BUG-012 (v2): `true` if `path` is a credential file that one of
/// the NN-L-FIM-011..017 **read**-detection rules matches on. This is
/// the SINGLE SOURCE OF TRUTH the FIM drain
/// (`fim::drain::process_drift`) consults to decide whether an
/// `Opened` (read) event must still flow to the rule engine.
///
/// A read is not an integrity change, so `Opened` never produces a
/// FIM-DRIFT row. But for these credential paths the `Opened` event is
/// the ONLY source feeding the cloud-cred (011..014,
/// [`evaluate_cred_read`]) and browser / password-manager / GPG
/// keyring (015..017, [`evaluate_cred_store_access`]) read rules —
/// dropping it at the drain would silently kill credential-theft-read
/// detection. By deriving this predicate from the very fragment lists
/// those rules match, the drain forwards exactly — and only — the
/// `Opened` events some rule can consume; a read of any OTHER watched
/// path carries no rule and is dropped as noise. The
/// `bug012_v2_is_credential_path_matches_every_rule_family` test pins
/// that this stays in lockstep with the rule fragment lists.
pub fn is_credential_path(path: &str) -> bool {
    AWS_CRED_FRAGMENTS
        .iter()
        .chain(AZURE_CRED_FRAGMENTS.iter())
        .chain(GCP_CRED_FRAGMENTS.iter())
        .chain(DOCKER_CRED_FRAGMENTS.iter())
        .chain(BROWSER_CRED_FRAGMENTS.iter())
        .chain(PASSWORD_MANAGER_FRAGMENTS.iter())
        .chain(GPG_KEYRING_FRAGMENTS.iter())
        .any(|f| path.contains(f))
}

/// NN-L-FIM-018: the login-record file `utmp`-family writers
/// legitimately rewrite. A Modified op by anything else is the
/// log-tamper shape.
const LASTLOG_PATHS: &[&str] = &["/var/log/lastlog"];

/// NN-L-FIM-019: the binary login-record logs (`wtmp` = successful
/// logins, `btmp` = failed). Same legitimate-writer set as -018.
const WTMP_BTMP_PATHS: &[&str] = &["/var/log/wtmp", "/var/log/btmp"];

/// The login-session machinery that legitimately appends to the
/// `utmp`-family records (via the libc utmp API), by the exe basename
/// [`OwnClient`] reads. A write by any other program is the tamper shape
/// NN-L-FIM-018/019 catch.
///
/// - `sshd-session`: OpenSSH >= 9.8 moved the per-session monitor (which
///   records the wtmp login and the btmp failed login) into it (Debian
///   13, Ubuntu 24.10+, RHEL 10).
/// - `systemd-update-utmp`: boot, shutdown and runlevel records (review
///   item 38).
/// - `systemd-executor`, `systemd`: a unit's `UtmpIdentifier=` record is
///   written by the forked child before it execs the unit's program (as
///   `systemd-executor` on systemd >= 255, else still as PID 1's exe);
///   its `comm` then reads `(agetty)` (review item 38).
const LOGIN_RECORD_WRITERS: &[&str] = &[
    "login",
    "sshd",
    "sshd-session",
    "systemd-logind",
    "systemd-update-utmp",
    "systemd-executor",
    "init",
    "systemd",
    "getty",
    "agetty",
    "mingetty",
    "lightdm",
    "gdm",
    "gdm3",
    "gdm-session-worker",
    "su",
    "sudo",
    "lastlog",
    "lastlog2",
];

/// Review 83: the account tools that write `/etc/passwd`, `/etc/shadow`
/// and `/var/log/lastlog` by design (shadow-utils, libuser, systemd), by
/// exe basename.
const ACCOUNT_TOOLS: &[&str] = &[
    "passwd",
    "chsh",
    "chfn",
    "chage",
    "gpasswd",
    "expiry",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "groupmod",
    "groupdel",
    "chpasswd",
    "chgpasswd",
    "newusers",
    "pwconv",
    "pwunconv",
    "grpconv",
    "grpunconv",
    "vipw",
    "vigr",
    "pwck",
    "grpck",
    "systemd-sysusers",
    "luseradd",
    "lusermod",
    "luserdel",
    "lgroupadd",
    "lgroupmod",
    "lgroupdel",
    "lpasswd",
    "lchage",
    "lchfn",
    "lchsh",
    "lnewusers",
];

/// NN-L-FIM-020: shell-history file fragments. The clear-history
/// attack deletes or renames these (truncate-in-place is
/// indistinguishable from a normal append at the rule layer without
/// file size — deferred; the Deleted/Renamed signal is unambiguous).
const SHELL_HISTORY_FRAGMENTS: &[&str] = &[".bash_history", ".zsh_history"];

/// NN-L-FIM-021: PAM modules live under a `security/` directory and
/// end in `.so`. The arch-specific lib dir varies
/// (`/lib/security/`, `/usr/lib/x86_64-linux-gnu/security/`, …), so
/// the `/security/` fragment + `.so` suffix is the portable match.
const PAM_MODULE_DIR_FRAGMENT: &str = "/security/";
const PAM_MODULE_SUFFIX: &str = ".so";

/// NN-L-FIM-022: the dynamic-linker preload file. Its mere presence
/// is a near-certain LD_PRELOAD-rootkit indicator (it legitimately
/// does not exist on a stock host).
const LD_SO_PRELOAD_PATH: &str = "/etc/ld.so.preload";

/// NN-L-FIM-023: systemd timer units end in `.timer` and live under
/// the same unit dirs as NN-L-FIM-009 ([`SYSTEMD_UNIT_PREFIXES`]).
const SYSTEMD_TIMER_SUFFIX: &str = ".timer";

// ── D3 shared helpers ───────────────────────────────────────────────

/// Shared shape for the credential-store access rules
/// (NN-L-FIM-015/016/017): a read (`Opened`) OR write (`Modified`)
/// of a credential file by a process OTHER than the store's own
/// application. Mirrors [`evaluate_cred_read`] but widens the op set
/// to include writes (a write to a browser/PM/GPG store by a foreign
/// process is also an indicator). High + KillProcess.
fn evaluate_cred_store_access(
    rule: &dyn Rule,
    event: &Event,
    path_fragments: &[&str],
    reasoning: &str,
) -> Option<Verdict> {
    let fe = as_fim(event)?;
    if !matches!(fe.op, FimOp::Opened | FimOp::Modified) {
        return None;
    }
    if !path_fragments.iter().any(|f| fe.path.contains(f)) {
        return None;
    }
    // Lot 340 (the mini-hunt, the alpha's daily false positives): a
    // directory of the store opened — its listing, as an indexer's walk
    // makes it (plocate's daily `updatedb`, a `find /`) — names the store's
    // files and reads none: no verdict. A file of it opened is judged.
    if fe.op == FimOp::Opened && fe.is_dir {
        return None;
    }
    // Review 85: the application that owns the store is exempted by
    // [`OwnClient`], which reads what the kernel executed.
    Some(fim_verdict(
        rule,
        fe,
        ResponseAction::KillProcess,
        Severity::High,
        reasoning,
    ))
}

/// Shared shape for the login-record tamper rules
/// (NN-L-FIM-018/019): a `Modified` op on an exact `utmp`-family
/// path. High + KillProcess, unless [`OwnClient`] finds the writer is
/// one of [`LOGIN_RECORD_WRITERS`].
fn evaluate_login_record_tamper(
    rule: &dyn Rule,
    event: &Event,
    exact_paths: &[&str],
    reasoning: &str,
) -> Option<Verdict> {
    let fe = as_fim(event)?;
    if fe.op != FimOp::Modified {
        return None;
    }
    if !exact_paths.iter().any(|p| fe.path == *p) {
        return None;
    }
    // Review 85: the login machinery is exempted by [`OwnClient`], which
    // reads what the kernel executed.
    Some(fim_verdict(
        rule,
        fe,
        ResponseAction::KillProcess,
        Severity::High,
        reasoning,
    ))
}

/// systemd renames a unit's forked child to `(<ExecStart basename>)`
/// (the last 8 characters when longer) between fork and exec, and that
/// pre-exec child is the one that writes the unit's `UtmpIdentifier=`
/// INIT_PROCESS record into utmp/wtmp. On systemd >= 255 it is the
/// `systemd-executor` process carrying that name. Every getty start
/// therefore writes `/var/log/wtmp` as `(agetty)` before the same PID
/// writes again as `agetty` after exec.
///
/// Strips exactly one surrounding pair of parentheses so the
/// login-record allowlist matches the real program name. Anything else
/// in parentheses (`(sed)`, `((agetty))`) still has to match the list
/// after stripping, so the exemption grants nothing beyond what the
/// bare comm already would.
fn systemd_preexec_name(comm: &str) -> &str {
    comm.strip_prefix('(')
        .and_then(|c| c.strip_suffix(')'))
        .unwrap_or(comm)
}

// ── NN-L-FIM-015 — browser stored credentials accessed ─────────────

/// Read or write of a browser credential store by a non-browser
/// process. MITRE T1555.003 (Credentials from Web Browsers).
pub struct NnLFim015BrowserCredsAccessed;

impl Rule for NnLFim015BrowserCredsAccessed {
    fn id(&self) -> &'static str {
        "NN-L-FIM-015_BrowserCredsAccessed"
    }
    fn name(&self) -> &'static str {
        "Browser stored credentials accessed by non-browser process"
    }
    fn category(&self) -> &'static str {
        "fim_credential_access"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::CredentialAccess, "T1555.003")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        evaluate_cred_store_access(
            self,
            event,
            BROWSER_CRED_FRAGMENTS,
            "Browser stored-credential file accessed by a non-browser \
             process — MITRE T1555.003; posture → ENGAGED",
        )
    }
}

// ── NN-L-FIM-016 — password-manager DB accessed ────────────────────

/// Read or write of a KeePass `*.kdbx` / `pass` store by a process
/// other than a known password manager. MITRE T1555.005 (Password
/// Managers).
pub struct NnLFim016PasswordManagerDbAccessed;

impl Rule for NnLFim016PasswordManagerDbAccessed {
    fn id(&self) -> &'static str {
        "NN-L-FIM-016_PasswordManagerDbAccessed"
    }
    fn name(&self) -> &'static str {
        "Password-manager database accessed by foreign process"
    }
    fn category(&self) -> &'static str {
        "fim_credential_access"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::CredentialAccess, "T1555.005")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        evaluate_cred_store_access(
            self,
            event,
            PASSWORD_MANAGER_FRAGMENTS,
            "Password-manager database accessed by a process other than a \
             known password manager — MITRE T1555.005; posture → ENGAGED",
        )
    }
}

// ── NN-L-FIM-017 — GPG keyring accessed ────────────────────────────

/// Read or write of `~/.gnupg/*` by a process other than the GnuPG
/// toolchain. MITRE T1552.004 (Private Keys).
pub struct NnLFim017GpgKeyringAccessed;

impl Rule for NnLFim017GpgKeyringAccessed {
    fn id(&self) -> &'static str {
        "NN-L-FIM-017_GpgKeyringAccessed"
    }
    fn name(&self) -> &'static str {
        "GPG keyring accessed by non-GnuPG process"
    }
    fn category(&self) -> &'static str {
        "fim_credential_access"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::CredentialAccess, "T1552.004")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        evaluate_cred_store_access(
            self,
            event,
            GPG_KEYRING_FRAGMENTS,
            "GPG keyring accessed by a process outside the GnuPG toolchain \
             — MITRE T1552.004; posture → ENGAGED",
        )
    }
}

// ── NN-L-FIM-018 — lastlog tampered ────────────────────────────────

/// Modification of `/var/log/lastlog` by a non-login-session
/// process. MITRE T1070 (Indicator Removal).
pub struct NnLFim018LastlogTampered;

impl Rule for NnLFim018LastlogTampered {
    fn id(&self) -> &'static str {
        "NN-L-FIM-018_LastlogTampered"
    }
    fn name(&self) -> &'static str {
        "lastlog tampered by non-login process"
    }
    fn category(&self) -> &'static str {
        "fim_defense_evasion"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::DefenseImpairment, "T1685.006")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        evaluate_login_record_tamper(
            self,
            event,
            LASTLOG_PATHS,
            "/var/log/lastlog modified by a non-login process — \
             login-trace tampering (T1070); posture → ENGAGED",
        )
    }
}

// ── NN-L-FIM-019 — wtmp / btmp tampered ────────────────────────────

/// Modification of `/var/log/wtmp` or `/var/log/btmp` by a
/// non-login-session process. MITRE T1070.
pub struct NnLFim019WtmpBtmpTampered;

impl Rule for NnLFim019WtmpBtmpTampered {
    fn id(&self) -> &'static str {
        "NN-L-FIM-019_WtmpBtmpTampered"
    }
    fn name(&self) -> &'static str {
        "wtmp/btmp tampered by non-login process"
    }
    fn category(&self) -> &'static str {
        "fim_defense_evasion"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::DefenseImpairment, "T1685.006")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        // lot 347: the packaged unit whose work it is (its image and its
        // unit's cgroup, read by the drain while it wrote) — the review of
        // #556 (F5): an append of whole records only (one dirty mark per
        // inode credits the last writer with every write since the drain's
        // last read)
        if as_fim(event).is_some_and(|fe| {
            super::unit_writers::unit_of(fe).is_some()
                && super::unit_writers::appended_whole_records(fe)
        }) {
            return None;
        }
        evaluate_login_record_tamper(
            self,
            event,
            WTMP_BTMP_PATHS,
            "/var/log/wtmp or btmp modified by a non-login process — \
             login-trace tampering (T1070); posture → ENGAGED",
        )
    }
}

// ── NN-L-FIM-020 — shell history cleared ───────────────────────────

/// Deletion or rename of a shell-history file. MITRE T1070.003
/// (Clear Command History). Medium + Log — operators do clear
/// history; the audit chain records it for review.
pub struct NnLFim020ShellHistoryCleared;

impl Rule for NnLFim020ShellHistoryCleared {
    fn id(&self) -> &'static str {
        "NN-L-FIM-020_ShellHistoryCleared"
    }
    fn name(&self) -> &'static str {
        "Shell history deleted or renamed"
    }
    fn category(&self) -> &'static str {
        "fim_defense_evasion"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::Stealth, "T1070.003")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if !matches!(fe.op, FimOp::Deleted | FimOp::Renamed) {
            return None;
        }
        if !SHELL_HISTORY_FRAGMENTS.iter().any(|f| fe.path.contains(f)) {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::Log,
            Severity::Medium,
            "Shell-history file deleted or renamed — command-history \
             clearing (T1070.003); posture → ALERTED",
        ))
    }
}

// ── NN-L-FIM-021 — PAM module modified ─────────────────────────────

/// Creation or modification of a PAM module (`*.so` under a
/// `security/` directory). MITRE T1543 / T1556 (Modify
/// Authentication Process). Critical — a malicious PAM module is a
/// credential-harvesting + auth-bypass persistence primitive.
pub struct NnLFim021PamModuleModified;

impl Rule for NnLFim021PamModuleModified {
    fn id(&self) -> &'static str {
        "NN-L-FIM-021_PamModuleModified"
    }
    fn name(&self) -> &'static str {
        "PAM module created or modified"
    }
    fn category(&self) -> &'static str {
        "fim_persistence"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[
            AttackRef::new(Tactic::Persistence, "T1556.003"),
            AttackRef::new(Tactic::CredentialAccess, "T1556.003"),
        ];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if !matches!(fe.op, FimOp::Created | FimOp::Modified) {
            return None;
        }
        // BUG-022: `child_truncated` means the dropped leaf overflowed
        // the inline buffer and lost its `.so` suffix — a >63-byte
        // filename in a `security/` dir is itself anomalous, so fire on
        // the dir match alone rather than let truncation be a bypass.
        if !(fe.path.contains(PAM_MODULE_DIR_FRAGMENT)
            && (fe.path.ends_with(PAM_MODULE_SUFFIX) || fe.child_truncated))
        {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcessTree,
            Severity::Critical,
            "PAM module created or modified — auth-bypass / credential-harvest \
             persistence (T1543/T1556); kill tree + posture → COMBAT",
        ))
    }
}

// ── NN-L-FIM-022 — ld.so.preload modified ──────────────────────────

/// Creation or modification of `/etc/ld.so.preload`. MITRE
/// T1574.006 (Dynamic Linker Hijacking). Critical — the file is the
/// canonical LD_PRELOAD-rootkit anchor and legitimately absent on a
/// stock host, so no comm exemption is warranted.
pub struct NnLFim022LdSoPreloadModified;

impl Rule for NnLFim022LdSoPreloadModified {
    fn id(&self) -> &'static str {
        "NN-L-FIM-022_LdSoPreloadModified"
    }
    fn name(&self) -> &'static str {
        "/etc/ld.so.preload created or modified"
    }
    fn category(&self) -> &'static str {
        "fim_persistence"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[
            AttackRef::new(Tactic::Execution, "T1574.006"),
            AttackRef::new(Tactic::Stealth, "T1574.006"),
        ];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if !matches!(fe.op, FimOp::Created | FimOp::Modified) {
            return None;
        }
        if fe.path != LD_SO_PRELOAD_PATH {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcessTree,
            Severity::Critical,
            "/etc/ld.so.preload created or modified — LD_PRELOAD rootkit \
             anchor (T1574.006); kill tree + posture → COMBAT",
        ))
    }
}

// ── NN-L-FIM-023 — systemd timer unit created ──────────────────────

/// Creation or modification of a systemd `.timer` unit under a
/// system unit directory. MITRE T1053.006 (Scheduled Task/Job:
/// Systemd Timers) — complements the NN-L-FIM-009 `.service`
/// drop-in rule.
pub struct NnLFim023SystemdTimerCreated;

impl Rule for NnLFim023SystemdTimerCreated {
    fn id(&self) -> &'static str {
        "NN-L-FIM-023_SystemdTimerCreated"
    }
    fn name(&self) -> &'static str {
        "systemd timer unit created"
    }
    fn category(&self) -> &'static str {
        "fim_persistence"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::Persistence, "T1053.006")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if !matches!(fe.op, FimOp::Created | FimOp::Modified) {
            return None;
        }
        // BUG-022: a truncated child leaf (overflowed the inline buffer,
        // lost its `.timer` suffix) in a unit dir still fires — a
        // >63-byte unit filename is anomalous and must not be a bypass.
        if !(starts_with_any(&fe.path, SYSTEMD_UNIT_PREFIXES)
            && (fe.path.ends_with(SYSTEMD_TIMER_SUFFIX) || fe.child_truncated))
        {
            return None;
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcess,
            Severity::High,
            "systemd .timer unit created or modified — scheduled-task \
             persistence (T1053.006); posture → ENGAGED",
        ))
    }
}

// ── NN-L-FIM-024 — anti-tamper bait file tampered ──────────────────

/// The inert "NN control-surface" bait files (Tappa 9.5.1). Names
/// suggest a way to disable the agent (kill switches, maintenance flags,
/// override tokens); NN never reads them and no operator workflow writes
/// them, across the config (`/etc`), state (`/var/lib`) and runtime
/// (`/run`) dirs an attacker inspects for agent state. External audit
/// NN-AUD-289 (FIMR-015): the paths of the bait table
/// ([`crate::fim::baits::BAITS`]), which holds each with its content.
pub const HONEYPOT_PATHS: &[&str] = &crate::fim::baits::BAIT_PATHS;

/// NN-L-FIM-024's match: a mutation — create, modify, delete, rename, a
/// chmod or chown (Wave 2, TST-004) — of one of the [`HONEYPOT_PATHS`].
/// Lab PR 162: shared with the posture trigger `ControlSurfaceTamper`
/// (`posture::triggers`), so the two cannot drift apart; both leave out
/// the agent itself.
pub fn is_bait_tamper(fe: &FimEvent) -> bool {
    matches!(
        fe.op,
        FimOp::Created | FimOp::Modified | FimOp::Deleted | FimOp::Renamed | FimOp::AttrChanged
    ) && HONEYPOT_PATHS.contains(&fe.path.as_str())
}

/// Lot 373: a bait tamper that is decisive tamper evidence — any but a
/// bait created with no kernel record of its writer that holds the bait's
/// own content ([`super::unknown_writer::benign_bait`]): NN-L-FIM-024
/// records that one High, and the posture's `ControlSurfaceTamper` raises
/// no COMBAT on it (the agent's own boot sweep re-creating the `/run` pair
/// was one, at every boot of rc7).
pub fn is_decisive_bait_tamper(fe: &FimEvent) -> bool {
    is_bait_tamper(fe) && !super::unknown_writer::benign_bait(fe)
}

/// NN-L-FIM-024: tamper of an anti-tamper bait file. ANY mutation —
/// create, modify, delete, rename — is an adversary probing for an
/// agent off-switch. Critical → KillProcessTree, and (lab PR 162) the
/// posture trigger `ControlSurfaceTamper` → COMBAT. MITRE T1562.001
/// (Impair Defenses: Disable or Modify Tools).
///
/// Holds the agent's own PID as a backstop self-guard: the agent +
/// watchdog are already in `PROTECTED_PIDS` (the C2 BPF layer suppresses
/// their FimEvents), and the only steady-state agent writer is the Q5
/// boot integrity refresh — but the explicit `modifier_pid == own_pid`
/// check guarantees a recreate can never self-detonate even if the BPF
/// exemption ever regresses.
pub struct NnLFim024AntiTamperHoneypotModified {
    own_pid: u32,
}

impl NnLFim024AntiTamperHoneypotModified {
    /// Construct with an explicit self-PID (tests pass a fixed value).
    pub fn new(own_pid: u32) -> Self {
        Self { own_pid }
    }

    /// Production constructor — captures the agent's PID at build time
    /// (`fim_rules()` runs in the agent process at boot).
    pub fn with_self_pid() -> Self {
        Self::new(std::process::id())
    }
}

impl Rule for NnLFim024AntiTamperHoneypotModified {
    fn id(&self) -> &'static str {
        "NN-L-FIM-024_AntiTamperHoneypotModified"
    }
    fn name(&self) -> &'static str {
        // No "honeypot/decoy/canary" in any attacker-readable verdict
        // string — a compromised-host log reader must not learn the file
        // is bait. (The ID above is the internal operator-facing
        // telemetry key, deliberately outside the leak contract.)
        "Anti-tamper control-surface file tampered"
    }
    fn category(&self) -> &'static str {
        "fim_anti_tamper"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::DefenseImpairment, "T1685")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if !is_bait_tamper(fe) {
            return None;
        }
        // Backstop self-guard (Q5 boot recreate); PROTECTED_PIDS already
        // exempts the agent at the BPF layer.
        if fe.modifier_pid == self.own_pid {
            return None;
        }
        // Lot 373 (the rc7 soak): a bait created with no kernel record of
        // its writer, holding the bait's own content — no hostile content,
        // no writer to act on: never Critical or COMBAT on the unknown
        // writer alone. Any other content (or one not read) is Critical.
        if super::unknown_writer::benign_bait(fe) {
            return Some(fim_verdict(
                self,
                fe,
                ResponseAction::Log,
                Severity::High,
                "NorthNarrow control-surface file created with no kernel record of its \
                 writer (writer unknown: found at a look); it holds the file as the agent and \
                 the install write it, no hostile content — recorded High, nothing to act on \
                 (lot 373)",
            ));
        }
        let reasoning = if super::unknown_writer::writer_unknown(fe) {
            "NorthNarrow control-surface file created with no kernel record of its writer \
             (writer unknown: found at a look), holding content the agent and the install \
             never write — an attempt on an agent off-switch (T1562.001); kill tree + \
             posture → COMBAT"
        } else {
            "NorthNarrow control-surface file tampered — adversary \
             probing for an agent off-switch (T1562.001); kill tree + \
             posture → COMBAT"
        };
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::KillProcessTree,
            Severity::Critical,
            reasoning,
        ))
    }
}

// ── NN-L-FIM-025 — file capability granted (review 86) ────────────

/// Capability names by bit (linux/capability.h).
pub(crate) const CAP_NAMES: [&str; 41] = [
    "cap_chown",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_fowner",
    "cap_fsetid",
    "cap_kill",
    "cap_setgid",
    "cap_setuid",
    "cap_setpcap",
    "cap_linux_immutable",
    "cap_net_bind_service",
    "cap_net_broadcast",
    "cap_net_admin",
    "cap_net_raw",
    "cap_ipc_lock",
    "cap_ipc_owner",
    "cap_sys_module",
    "cap_sys_rawio",
    "cap_sys_chroot",
    "cap_sys_ptrace",
    "cap_sys_pacct",
    "cap_sys_admin",
    "cap_sys_boot",
    "cap_sys_nice",
    "cap_sys_resource",
    "cap_sys_time",
    "cap_sys_tty_config",
    "cap_mknod",
    "cap_lease",
    "cap_audit_write",
    "cap_audit_control",
    "cap_setfcap",
    "cap_mac_override",
    "cap_mac_admin",
    "cap_syslog",
    "cap_wake_alarm",
    "cap_block_suspend",
    "cap_audit_read",
    "cap_perfmon",
    "cap_bpf",
    "cap_checkpoint_restore",
];

/// Capabilities that make a binary a root backdoor for whoever runs it:
/// changing identity, bypassing file permissions, loading kernel code,
/// tracing or administering the system, granting capabilities.
const ROOT_EQUIVALENT_CAPS: u64 = (1 << 0)
    | (1 << 1)
    | (1 << 2)
    | (1 << 3)
    | (1 << 6)
    | (1 << 7)
    | (1 << 16)
    | (1 << 17)
    | (1 << 19)
    | (1 << 21)
    | (1 << 31)
    | (1 << 39);

pub(crate) fn capability_names(permitted: u64) -> String {
    (0..64)
        .filter(|bit| permitted & (1u64 << bit) != 0)
        .map(|bit| {
            CAP_NAMES
                .get(bit)
                .map_or_else(|| format!("cap_{bit}"), |n| (*n).to_string())
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Review 86 — a file capability granted, by any route (`setcap`, a
/// direct `setxattr`, `cp --preserve=xattr`, `tar --xattrs`). Whoever
/// runs the file gains the permitted set: `cap_setuid` on a copy of
/// python is a root shell for every user (T1548). The only rule before
/// it, R012, matched the `setcap` program's `comm`; in the lab
/// (2026-10-12, AlmaLinux 9) python granting `cap_dac_read_search` to a
/// copy of `cat` drew no verdict, and a user then read `/etc/shadow`
/// through it.
///
/// The grant is undone: [`ResponseAction::StripFileCapability`] removes
/// the xattr. Critical when the set holds a root-equivalent capability,
/// else High. A namespaced capability (inside a user namespace whose root
/// is not the host's, e.g. a rootless container build) grants nothing on
/// the host and is only recorded. The package manager installs files with
/// capabilities (`newuidmap`, `ping`, `dumpcap`): recorded at Low through
/// [`PackageManaged`]; an administrator's interactive sudo session through
/// [`InteractiveAdmin`].
pub struct NnLFim025FileCapabilityGranted<H: PostureAgent> {
    /// While the operator's trusted-installer window is open, a grant is
    /// recorded and kept: the planned way to add one from a script or a
    /// configuration-management run.
    installer_override: Arc<H::InstallerWindow>,
}

impl<H: PostureAgent> NnLFim025FileCapabilityGranted<H> {
    pub fn new(installer_override: Arc<H::InstallerWindow>) -> Self {
        Self { installer_override }
    }
}

impl<H: PostureAgent> Rule for NnLFim025FileCapabilityGranted<H> {
    fn id(&self) -> &'static str {
        "NN-L-FIM-025_FileCapabilityGranted"
    }
    fn name(&self) -> &'static str {
        "File capability granted"
    }
    fn category(&self) -> &'static str {
        "fim_privilege_escalation"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::PrivilegeEscalation, "T1548")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if fe.op != FimOp::CapabilitySet {
            return None;
        }
        let cap = fe.capability?;
        if cap.permitted == 0 {
            return None;
        }
        let names = capability_names(cap.permitted);
        let effective = if cap.effective { ", effective" } else { "" };
        if cap.namespaced {
            return Some(fim_verdict(
                self,
                fe,
                ResponseAction::Log,
                Severity::Medium,
                &format!(
                    "namespaced file capability granted ({names}{effective}): it applies \
                     only inside its user namespace"
                ),
            ));
        }
        let severity = if cap.permitted & ROOT_EQUIVALENT_CAPS != 0 {
            Severity::Critical
        } else {
            Severity::High
        };
        if H::installer_window_open(&self.installer_override) {
            return Some(fim_verdict(
                self,
                fe,
                ResponseAction::Log,
                severity,
                &format!(
                    "file capability granted ({names}{effective}) while the trusted-installer \
                     window is open: recorded, kept"
                ),
            ));
        }
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::StripFileCapability,
            severity,
            &format!(
                "file capability granted ({names}{effective}): whoever runs the file gains \
                 it (T1548)"
            ),
        ))
    }
}

// ── public builder ─────────────────────────────────────────────────

/// Build the FIM rules in evaluation order. The agent's
/// `decision::Engine` evaluates these alongside the existing
/// R001..R012 rules; FIM rules are early in the list so a FIM
/// hit short-circuits the process-event scan (process-event
/// rules return `None` on `Event::Fim` anyway, so order is
/// correctness-neutral — early is a perf hint only).
///
/// C5.1 added NN-L-FIM-010 (ransomware extension rename) at
/// the front of the Critical tier — ransomware is the
/// canonical kill-the-tree-immediately signal so it gets first
/// pass.
/// Lot 285: kmod's configuration directories (`modprobe.d(5)`): an
/// `install` or `remove` directive runs a command as root each time the
/// module is asked for (the kernel's own `request_module` included), an
/// `options` line changes what loads, a `blacklist` what does not.
pub const MODPROBE_CONFIG_PREFIXES: &[&str] = &[
    "/etc/modprobe.d/",
    "/run/modprobe.d/",
    "/usr/local/lib/modprobe.d/",
    "/lib/modprobe.d/",
    "/usr/lib/modprobe.d/",
    "/etc/modprobe.conf",
];

// ── NN-L-FIM-026 — kmod configuration written ───────────────────────

/// Lot 285: a file of kmod's configuration directories created, changed,
/// renamed, linked or removed. Persistence through an `install` directive
/// (T1547.006: a command run as root when the module is asked for, at
/// every boot by udev) needs no module at all. Outside a package
/// transaction (the writer's kernel-resolved lineage at the write,
/// [`AuthSessionTracker::is_package_transaction_write`]) a High record;
/// inside one, Low. No kill: the write is done when the event arrives.
pub struct NnLFim026ModprobeConfigWritten<H: PostureAgent> {
    lineage: AuthSessionTracker<H>,
}

impl<H: PostureAgent> NnLFim026ModprobeConfigWritten<H> {
    pub fn new(lineage: AuthSessionTracker<H>) -> Self {
        Self { lineage }
    }
}

/// `path` is in (or is) one of [`MODPROBE_CONFIG_PREFIXES`].
pub fn is_modprobe_config(path: &str) -> bool {
    MODPROBE_CONFIG_PREFIXES
        .iter()
        .any(|p| path.starts_with(p) && (p.ends_with('/') || path.len() == p.len()))
}

impl<H: PostureAgent> Rule for NnLFim026ModprobeConfigWritten<H> {
    fn id(&self) -> &'static str {
        "NN-L-FIM-026_ModprobeConfigWritten"
    }
    fn name(&self) -> &'static str {
        "Kernel module configuration written"
    }
    fn category(&self) -> &'static str {
        "fim_persistence"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::Persistence, "T1547.006")];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let fe = as_fim(event)?;
        if fe.op == FimOp::Opened {
            return None;
        }
        let hit =
            is_modprobe_config(&fe.path) || fe.dest_path.as_deref().is_some_and(is_modprobe_config);
        if !hit {
            return None;
        }
        let pkg = self.lineage.is_package_transaction_write(
            fe.modifier_pid,
            crate::posture::lineage::AsOf::judged(fe.timestamp_ns),
        );
        let (severity, reasoning) = if pkg {
            (
                Severity::Low,
                "Kernel module configuration (modprobe.d) written by the package manager \
                 (dpkg/rpm/dnf lineage): recorded",
            )
        } else {
            (
                Severity::High,
                "Kernel module configuration (modprobe.d) written outside a package \
                 transaction — an install/remove directive runs a command as root whenever \
                 the module is asked for (persistence, T1547.006): recorded, not killed (the \
                 write is done)",
            )
        };
        Some(fim_verdict(
            self,
            fe,
            ResponseAction::Log,
            severity,
            reasoning,
        ))
    }
}

/// Review 49 — a persistence-shaped write made by the package manager is
/// recorded, not killed.
///
/// dpkg, rpm and dnf write unit files, timers, cron drop-ins, PAM and
/// kernel modules and setuid binaries as a matter of course, and their
/// maintainer scripts edit the sensitive configs. In the lab
/// (2026-10-11, Ubuntu 24.04) NN-L-FIM-007/009/021 killed `dpkg` while it
/// installed and removed a package, and `apt-get install --reinstall
/// rsync` failed with `dpkg exited unexpectedly`. Killing the
/// transaction does not undo the write: it only leaves a half-installed
/// package behind, and it would break every unattended upgrade.
///
/// When the writer is, or descends from, a package manager in
/// [`crate::posture::lineage::PACKAGE_MANAGER_EXES`] (kernel-resolved exe,
/// never `comm`) whose run covers the write, a destructive verdict of the
/// wrapped rule becomes `Log` + `Low`. Rule id, category and reasoning are
/// kept, so the write stays in the signed detection chain.
///
/// External audit NN-AUD-284 (FIMR-010): `mandb` is not on that list (any
/// user runs it, and with `LD_PRELOAD` has it fork a `crontab`), and the
/// exemption ends with the transaction: the package manager runs, or ran
/// until shortly before the write
/// ([`AuthSessionTracker::is_package_transaction_write`]). A process a
/// finished transaction left behind gets the rule's verdict.
///
/// Trust boundary: root can always install a malicious package through
/// the real package manager, and that path is now logged instead of
/// killed. The posture machine already applies the same boundary to
/// these binaries. NN-L-FIM-022 (`/etc/ld.so.preload`), the bait and the
/// credential rules are deliberately not wrapped.
///
/// Lot 373 (the review of #580, F1): a wrapped rule may name what the
/// transaction does not lower ([`Self::with_floor`]): such a write is
/// recorded High, kept, never Low.
pub struct PackageManaged<H: PostureHost> {
    inner: Box<dyn Rule>,
    lineage: AuthSessionTracker<H>,
    floor: Option<PackageFloor>,
}

/// Lot 373 (the review of #580, F1): what in a write a package transaction
/// does not lower — `Some(what)` for the record.
pub type PackageFloor = fn(&FimEvent) -> Option<String>;

impl<H: PostureHost> PackageManaged<H> {
    pub fn new(inner: Box<dyn Rule>, lineage: AuthSessionTracker<H>) -> Self {
        Self {
            inner,
            lineage,
            floor: None,
        }
    }

    /// Lot 373 (the review of #580, F1): a write `floor` names, made in a
    /// package transaction, is recorded High and kept (`Log`: killing the
    /// transaction or undoing its write would leave a half-installed
    /// package), not lowered to Low — NN-L-FIM-025's grant of a capability
    /// beyond the narrow set ([`super::file_caps::grant_beyond_package`]):
    /// the package's own root maintainer script decides what the transaction
    /// vouches for.
    pub fn with_floor(mut self, floor: PackageFloor) -> Self {
        self.floor = Some(floor);
        self
    }
}

impl<H: PostureHost> Rule for PackageManaged<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        if verdict.action == ResponseAction::Log {
            return Some(verdict);
        }
        let Event::Fim(fe) = event else {
            return Some(verdict);
        };
        if !self.lineage.is_package_transaction_write(
            fe.modifier_pid,
            crate::posture::lineage::AsOf::judged(fe.timestamp_ns),
        ) {
            return Some(verdict);
        }
        if let Some(what) = self.floor.and_then(|floor| floor(fe)) {
            return Some(Verdict {
                action: ResponseAction::Log,
                severity: Severity::High,
                reasoning: format!(
                    "{} [written by the package manager (dpkg/rpm/dnf lineage): recorded, kept \
                     — but {what} is not lowered by a package transaction, whose own root \
                     maintainer script decides what it vouches for (lot 373)]",
                    verdict.reasoning
                ),
                ..verdict
            });
        }
        Some(Verdict {
            action: ResponseAction::Log,
            severity: Severity::Low,
            reasoning: format!(
                "{} [written by the package manager (dpkg/rpm/dnf lineage): recorded, not \
                 killed — killing the transaction would leave a half-installed package]",
                verdict.reasoning
            ),
            ..verdict
        })
    }
}

/// Lot 367 (pre-alpha Phase 3-bis, F3b-5): `path` is one of snapd's own
/// unit files — the mount unit of a snap's revision (`snap-<name>-<rev>.mount`,
/// `var-lib-snapd-snap-….mount` where snaps live under `/var/lib/snapd/snap`)
/// or the unit of a snap's service, socket or timer (`snap.<snap>.<app>.…`),
/// written in `/etc/systemd/system/` or one of its `.wants/` or `.requires/`
/// directories, or the temporary file snapd writes it through
/// (`<name>.<random>~`, renamed onto the name). By name only: the writer is
/// judged apart ([`AuthSessionTracker::is_snapd_write`]).
pub fn is_snapd_unit_file(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/etc/systemd/system/") else {
        return false;
    };
    let name = match rest.split_once('/') {
        None => rest,
        Some((dir, name)) => {
            let wants = dir.len() > ".wants".len() && dir.ends_with(".wants");
            let requires = dir.len() > ".requires".len() && dir.ends_with(".requires");
            if !(wants || requires) || name.contains('/') {
                return false;
            }
            name
        }
    };
    // snapd's atomic write: `<name>.<random>~`
    let name = match name.strip_suffix('~').and_then(|n| n.rsplit_once('.')) {
        Some((base, random))
            if !random.is_empty()
                && random.len() <= 24
                && random.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            base
        }
        Some(_) => return false,
        None => name,
    };
    let middle = |prefix: &str, suffix: &str| {
        name.strip_prefix(prefix)
            .and_then(|n| n.strip_suffix(suffix))
            .is_some_and(|m| !m.is_empty())
    };
    middle("snap-", ".mount")
        || middle("var-lib-snapd-snap-", ".mount")
        || [".service", ".socket", ".timer"]
            .iter()
            .any(|suffix| middle("snap.", suffix))
}

/// Lot 367 (pre-alpha Phase 3-bis, F3b-5): snapd's own unit files written
/// by the host's snapd are recorded Low, not High. A `snap install` writes
/// the mount unit of each snap it installs (and of the base it pulls in),
/// each through a temporary file: the lab saw 4 to 8 High NN-L-FIM-009
/// records per install on Ubuntu, where the daemon runs re-executed from the
/// snapd snap, which the package carve-out ([`PackageManaged`]) does not
/// know. A destructive verdict of `inner` becomes `Log` + `Low` when the
/// file is one of snapd's own ([`is_snapd_unit_file`]) AND the writer is
/// the host's snapd in its run ([`AuthSessionTracker::is_snapd_write`]:
/// the review of #574 (F2), the process systemd's `snapd.service` started,
/// in its cgroup with clean lot 277/281 marks, read through `facts`):
/// neither the name alone (another process writing `snap-x.mount` keeps the
/// rule's verdict) nor the writer alone (snapd writing another unit keeps
/// it too), nor a file at snapd's path run outside its unit. Rule id and
/// reasoning kept: the write stays in the signed chain.
pub struct SnapdOwnUnits<H: PostureHost> {
    inner: Box<dyn Rule>,
    lineage: AuthSessionTracker<H>,
    facts: Arc<dyn crate::decision::rule_policy::ActorFacts>,
}

impl<H: PostureHost> SnapdOwnUnits<H> {
    pub fn new(
        inner: Box<dyn Rule>,
        lineage: AuthSessionTracker<H>,
        facts: Arc<dyn crate::decision::rule_policy::ActorFacts>,
    ) -> Self {
        Self {
            inner,
            lineage,
            facts,
        }
    }
}

impl<H: PostureHost> Rule for SnapdOwnUnits<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        if verdict.action == ResponseAction::Log {
            return Some(verdict);
        }
        let Event::Fim(fe) = event else {
            return Some(verdict);
        };
        if !is_snapd_unit_file(&fe.path) {
            return Some(verdict);
        }
        let at = crate::posture::lineage::AsOf::judged(fe.timestamp_ns);
        if !self
            .lineage
            .is_snapd_write(fe.modifier_pid, at, self.facts.as_ref())
        {
            return Some(verdict);
        }
        Some(Verdict {
            action: ResponseAction::Log,
            severity: Severity::Low,
            reasoning: format!(
                "{} [one of snapd's own unit files (a snap's mount or service unit), written \
                 by the host's snapd in its run (snapd.service's process, in its cgroup): \
                 recorded, not killed]",
                verdict.reasoning
            ),
            ..verdict
        })
    }
}

/// Lot 352: how long the records of one package-manager process's writes
/// in the kernel's module trees are coalesced into its first (lot 376: and
/// its Low records of a rule [`TransactionCoalesced`] wraps).
const KMOD_TRANSACTION_COALESCE_NS: u64 = 15 * 60 * 1_000_000_000;

/// Lot 352: the package-manager processes whose first module-tree record
/// is remembered at most (the oldest forgotten first).
const KMOD_TRANSACTIONS_MAX: usize = 256;

/// Lot 352, shared since lot 376: the time of each package-transaction
/// process's first recorded write of a rule, in insertion order — at most
/// [`KMOD_TRANSACTIONS_MAX`] processes, the oldest forgotten first.
///
/// The review of #583 (F6): keyed by the process — its pid and its start
/// (`FimEvent::modifier_start`, 0 when the kernel's record gave none) — so
/// a pid another process takes within the window records its own first.
#[derive(Default)]
struct TransactionFirsts {
    first: Mutex<VecDeque<((u32, u64), u64)>>,
}

impl TransactionFirsts {
    /// The write at `ts_ns` of `pid` started at `start` is the first of its
    /// transaction to record (none of that process's writes recorded within
    /// [`KMOD_TRANSACTION_COALESCE_NS`] before it).
    fn first_of_transaction(&self, pid: u32, start: u64, ts_ns: u64) -> bool {
        let mut first = self.first.lock();
        if let Some(i) = first.iter().position(|(p, _)| *p == (pid, start)) {
            let at = first[i].1;
            if ts_ns >= at && ts_ns - at < KMOD_TRANSACTION_COALESCE_NS {
                return false;
            }
            first.remove(i);
        }
        if first.len() >= KMOD_TRANSACTIONS_MAX {
            first.pop_front();
        }
        first.push_back(((pid, start), ts_ns));
        true
    }
}

/// Lot 352 (pre-alpha Phase 4, NN-L-FIM-008 over the whole tree): the
/// module trees' writes that are no module installed behind the package
/// manager's back. `inner` is NN-L-FIM-008 behind [`PackageManaged`].
///
/// - A package transaction's (its `Low` record): a kernel package writes
///   thousands of files below `/lib/modules/<version>/` (each module, its
///   `.dpkg-new`, the indexes its postinst's `depmod` rewrites). The first
///   write of each package-manager process is recorded; the rest of that
///   process's writes within [`KMOD_TRANSACTION_COALESCE_NS`] are counted
///   into the detection budget as coalesced (the next record's
///   `suppressed_before`, and up to 8 sample paths in the reporter's signed
///   entry) — no detection is lost, the store is not flooded.
/// - `depmod`'s own index files (`<tree>/<version>/modules.*`) written by
///   the host's `kmod` (the multi-call binary `depmod` is; by the image the
///   exec recorded, [`AuthSessionTracker::ran_host_file`]): an
///   administrator's `depmod -a`, `make modules_install`'s. `Low` record:
///   an index names modules, it is none — a module written to the tree is
///   judged on its own write.
///
/// Anything else keeps NN-L-FIM-008's verdict.
pub struct KmodTreeWrites<H: PostureHost> {
    inner: Box<dyn Rule>,
    lineage: AuthSessionTracker<H>,
    /// pid → the time of its first recorded write.
    first: TransactionFirsts,
}

impl<H: PostureHost> KmodTreeWrites<H> {
    pub fn new(inner: Box<dyn Rule>, lineage: AuthSessionTracker<H>) -> Self {
        Self {
            inner,
            lineage,
            first: TransactionFirsts::default(),
        }
    }

    /// The writer ran the host's `kmod` (`/usr/bin/kmod`, `/bin/kmod`).
    fn runs_host_kmod(&self, pid: u32, ts_ns: u64) -> bool {
        let at = crate::posture::lineage::AsOf::judged(ts_ns);
        ["/usr/bin/kmod", "/bin/kmod"]
            .iter()
            .any(|p| self.lineage.ran_host_file(pid, at, p))
    }
}

impl<H: PostureHost> Rule for KmodTreeWrites<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        let Event::Fim(fe) = event else {
            return Some(verdict);
        };
        if verdict.action == ResponseAction::Log {
            let at = crate::posture::lineage::AsOf::judged(fe.timestamp_ns);
            if self
                .lineage
                .is_package_transaction_write(fe.modifier_pid, at)
                && !self.first.first_of_transaction(
                    fe.modifier_pid,
                    fe.modifier_start,
                    fe.timestamp_ns,
                )
            {
                crate::detection_budget::count_coalesced(self.id(), fe.modifier_uid, || {
                    (fe.path.clone(), fe.path.clone())
                });
                return None;
            }
            return Some(verdict);
        }
        if is_kmod_index(&fe.path) && self.runs_host_kmod(fe.modifier_pid, fe.timestamp_ns) {
            return Some(Verdict {
                action: ResponseAction::Log,
                severity: Severity::Low,
                reasoning: format!(
                    "{} [an index of the module tree written by the host's depmod (kmod): \
                     recorded — the modules it names inside the tree are judged on their \
                     own writes]",
                    verdict.reasoning
                ),
                ..verdict
            });
        }
        Some(verdict)
    }
}

/// Lot 376 (the rc9 soak: NN-L-FIM-009 Low ×142 on ubuntu2404, 104 of them
/// in the hour of one `apt-get` run — `dpkg` unpacking the packages' unit
/// files): a rule's Low record of a package transaction's write — its
/// package carve-out's ([`PackageManaged`]) — is coalesced as lot 352
/// coalesces the module trees' ([`KmodTreeWrites`]): the first of each
/// package-manager process within [`KMOD_TRANSACTION_COALESCE_NS`] is
/// recorded; the rest are counted into the detection budget as coalesced
/// (the next record's `suppressed_before`, the reporter's signed entry
/// with their paths) — the evidence kept, the count truthful.
///
/// Anything else passes unchanged: a record that is not Low and `Log` (an
/// administrator's High, a held or acted kill), a write outside a package
/// transaction (by the lineage, as of the write), the same process's first
/// write after the window.
pub struct TransactionCoalesced<H: PostureHost> {
    inner: Box<dyn Rule>,
    lineage: AuthSessionTracker<H>,
    first: TransactionFirsts,
}

impl<H: PostureHost> TransactionCoalesced<H> {
    pub fn new(inner: Box<dyn Rule>, lineage: AuthSessionTracker<H>) -> Self {
        Self {
            inner,
            lineage,
            first: TransactionFirsts::default(),
        }
    }
}

impl<H: PostureHost> Rule for TransactionCoalesced<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        let Event::Fim(fe) = event else {
            return Some(verdict);
        };
        if verdict.action != ResponseAction::Log || verdict.severity != Severity::Low {
            return Some(verdict);
        }
        let at = crate::posture::lineage::AsOf::judged(fe.timestamp_ns);
        if self
            .lineage
            .is_package_transaction_write(fe.modifier_pid, at)
            && !self
                .first
                .first_of_transaction(fe.modifier_pid, fe.modifier_start, fe.timestamp_ns)
        {
            crate::detection_budget::count_coalesced(self.id(), fe.modifier_uid, || {
                (fe.path.clone(), fe.path.clone())
            });
            return None;
        }
        Some(verdict)
    }
}

/// Lot 283b (the coordinator's decision of 06/11/2026, after lot 283a's
/// benign corpus): a rule's kill held behind a [`PolicySwitch`] —
/// NN-L-FIM-007's and NN-L-FIM-009's, whose kill of the writer came after
/// the write and prevented nothing. The outermost wrapper: a package
/// transaction's Low record and an administrator's session's High record
/// pass unchanged (a `Log` is never held), so a signed `enforce` gives back
/// the kill only of what the carve-outs left a kill — never dpkg's.
pub struct SwitchHeld {
    inner: Box<dyn Rule>,
    switch: PolicySwitch,
}

impl SwitchHeld {
    pub fn new(inner: Box<dyn Rule>, switch: PolicySwitch) -> Self {
        Self { inner, switch }
    }
}

impl Rule for SwitchHeld {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        self.inner.evaluate(event).map(|v| self.switch.hold(v))
    }
}

/// Review 52 — a configuration or scheduling write made in an
/// administrator's interactive sudo/su session is recorded at the rule's
/// severity, not killed.
///
/// `sudo tee -a /etc/ssh/sshd_config`, `sudo systemctl edit`, `sudo vim
/// /etc/crontab` and `sudo useradd` write files these rules watch. The
/// write lands before the kill, so killing the writer never undid it: it
/// cost the administrator the editor, and in the lab (2026-10-12, Ubuntu
/// 24.04) `useradd` killed after `/etc/passwd` left an account with no
/// group and no home. [`AuthSessionTracker::is_interactive_admin`] wants
/// sudo or su in the writer's lineage, a login uid and a terminal, so a
/// service, a cron job, a command run without a terminal and a process
/// that reached root any other way keep the kill.
///
/// Wrapped: NN-L-FIM-003 (sensitive configs), -007 (cron drop-ins), -009
/// (systemd units) and -023 (timers). Not wrapped: the system-binary,
/// setuid, kernel-module and PAM-module rules (rootkit shapes; an
/// administrator installs those through the package manager), and, as for
/// [`PackageManaged`], `ld.so.preload`, `authorized_keys`, the bait and
/// the credential rules.
///
/// Trust boundary: whoever holds an administrator's session and sudo
/// password is that administrator to these rules. The write stays a
/// detection at the rule's severity in the signed chain, the posture
/// triggers still rise (they give sudo no pass), and the chain rules still
/// see it.
pub struct InteractiveAdmin<H: PostureHost> {
    inner: Box<dyn Rule>,
    lineage: AuthSessionTracker<H>,
}

impl<H: PostureHost> InteractiveAdmin<H> {
    pub fn new(inner: Box<dyn Rule>, lineage: AuthSessionTracker<H>) -> Self {
        Self { inner, lineage }
    }
}

impl<H: PostureHost> Rule for InteractiveAdmin<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        if verdict.action == ResponseAction::Log {
            return Some(verdict);
        }
        let Event::Fim(fe) = event else {
            return Some(verdict);
        };
        if !self.lineage.is_interactive_admin(
            fe.modifier_pid,
            crate::posture::lineage::AsOf::judged(fe.timestamp_ns),
        ) {
            return Some(verdict);
        }
        Some(Verdict {
            action: ResponseAction::Log,
            reasoning: format!(
                "{} [written in an interactive sudo/su session (login uid {}, terminal): \
                 recorded, not killed]",
                verdict.reasoning,
                self.lineage
                    .loginuid_of(fe.modifier_pid)
                    .map_or_else(|| "?".to_string(), |u| u.to_string())
            ),
            ..verdict
        })
    }
}

/// Review 85 — a credential store's own client, or the login machinery
/// writing the login records, told by what the kernel executed.
///
/// The credential-read, credential-store and login-record rules used to
/// return no verdict at all when the process's `comm` was on a list
/// (`aws`, `firefox`, `gpg`, `sshd`, …). A process sets its own `comm`
/// (`prctl(PR_SET_NAME)`), so in the lab (2026-10-12, Ubuntu 24.04)
/// python renamed to `aws` read `/root/.aws/credentials`, and renamed to
/// `sshd` appended to `/var/log/wtmp`, with no detection. The rules now
/// fire for every process, and this wrapper drops the verdict only for a
/// process whose exec identity ([`AuthSessionTracker::exec_identity`]:
/// the spawn cache, else `/proc`) is one of `clients` ([`ExecIdentity::is_client`](crate::posture::lineage::ExecIdentity::is_client)).
/// Python-based clients (gcloud, the Azure CLI, AWS CLI v1), whose `comm`
/// is `python3`, are now recognised too.
///
/// A process whose exec identity cannot be read (it exited before its
/// exec event was) is not exempted. A `comm` that names a client without
/// the identity to match is reported in the reasoning.
pub struct OwnClient<H: PostureHost> {
    inner: Box<dyn Rule>,
    clients: &'static [&'static str],
    lineage: AuthSessionTracker<H>,
}

impl<H: PostureHost> OwnClient<H> {
    pub fn new(
        inner: Box<dyn Rule>,
        clients: &'static [&'static str],
        lineage: AuthSessionTracker<H>,
    ) -> Self {
        Self {
            inner,
            clients,
            lineage,
        }
    }
}

impl<H: PostureHost> Rule for OwnClient<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        let Event::Fim(fe) = event else {
            return Some(verdict);
        };
        let identity = self.lineage.exec_identity(
            fe.modifier_pid,
            crate::posture::lineage::AsOf::judged(fe.timestamp_ns),
        );
        // A client reading another user's store (`aws` pointed at their
        // credentials file) is theft with the right tool: Q8 still acts.
        if !is_foreign_read(fe)
            && identity
                .as_ref()
                .is_some_and(|id| id.is_client(self.clients))
        {
            return None;
        }
        let comm = systemd_preexec_name(&fe.modifier_comm);
        let claimed = self.clients.iter().any(|c| {
            !c.starts_with('/') && (*c == comm || (comm.len() == 15 && c.starts_with(comm)))
        });
        if !claimed {
            return Some(verdict);
        }
        let ran = identity.map_or_else(
            || "a process whose exec could not be read".to_string(),
            |id| match &id.runs {
                crate::posture::lineage::Runs::Script(script) => {
                    format!("{} {}", id.exe.display(), script)
                }
                crate::posture::lineage::Runs::Inline => id.exe.display().to_string(),
                // lot 310: an inline program, a task, standard input
                crate::posture::lineage::Runs::Code => {
                    format!("{} (an inline program)", id.exe.display())
                }
                crate::posture::lineage::Runs::Unknown(_) => id.program(),
            },
        );
        Some(Verdict {
            reasoning: format!(
                "{} [named '{}' but the kernel ran {ran}]",
                verdict.reasoning, fe.modifier_comm
            ),
            ..verdict
        })
    }
}

/// Review 83 — a write by an account tool is recorded, not killed.
///
/// `passwd`, `chsh`, `useradd`, `usermod`, `chpasswd`, `systemd-sysusers`
/// and the rest of shadow-utils (and libuser's `l*` tools) write
/// `/etc/passwd`, `/etc/shadow` and `/var/log/lastlog` by design. The
/// write lands before the kill, so the kill never undid it: in the lab
/// (2026-10-12) `useradd` killed by NN-L-FIM-018 for resetting the new
/// uid's `lastlog` entry created no account on AlmaLinux 9, and killed by
/// NN-L-FIM-003 after `/etc/passwd` left an account with no group and no
/// home on Ubuntu 24.04. A user changing their own password with `passwd`
/// was killed the same way.
///
/// The tool is told by what the kernel executed ([`ExecIdentity::is_client`](crate::posture::lineage::ExecIdentity::is_client) over
/// [`ACCOUNT_TOOLS`]), never by `comm`. Its write is recorded: at Low
/// when a user other than root ran it (a setuid tool changing that user's
/// own entry), or (lot 348) when it runs in a package transaction — a
/// maintainer script's `adduser` creating the package's system account
/// ([`AuthSessionTracker::is_package_transaction_write`], the lineage's
/// identity: [`PackageManaged`] outside this wrapper passes a Log
/// through, so the transaction's Low is given here) —, else at the rule's
/// severity: a root process creating an account stays a detection worth
/// reading.
pub struct AccountTool<H: PostureHost> {
    inner: Box<dyn Rule>,
    lineage: AuthSessionTracker<H>,
}

impl<H: PostureHost> AccountTool<H> {
    pub fn new(inner: Box<dyn Rule>, lineage: AuthSessionTracker<H>) -> Self {
        Self { inner, lineage }
    }
}

impl<H: PostureHost> Rule for AccountTool<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        if verdict.action == ResponseAction::Log {
            return Some(verdict);
        }
        let Event::Fim(fe) = event else {
            return Some(verdict);
        };
        let Some(id) = self.lineage.exec_identity(
            fe.modifier_pid,
            crate::posture::lineage::AsOf::judged(fe.timestamp_ns),
        ) else {
            return Some(verdict);
        };
        if !id.is_client(ACCOUNT_TOOLS) {
            return Some(verdict);
        }
        // Lot 348: run in a package transaction (a maintainer script's
        // `adduser`), by the lineage's identity — the package wrapper
        // outside this one passes a Log through, so its Low is given here.
        let transaction = self.lineage.is_package_transaction_write(
            fe.modifier_pid,
            crate::posture::lineage::AsOf::judged(fe.timestamp_ns),
        );
        Some(Verdict {
            action: ResponseAction::Log,
            severity: if fe.modifier_uid == 0 && !transaction {
                verdict.severity
            } else {
                Severity::Low
            },
            reasoning: format!(
                "{} [written by the account tool {}{}: recorded, not killed — killing it \
                 mid-update leaves passwd, shadow and group inconsistent]",
                verdict.reasoning,
                id.exe.display(),
                if transaction {
                    " run by the package manager (dpkg/rpm/dnf lineage, a package transaction)"
                } else {
                    ""
                }
            ),
            ..verdict
        })
    }
}

/// Lot 340: the packaged log rotator, by the path the kernel executed (its
/// device and inode are checked against the file there).
const LOGROTATE_EXES: &[&str] = &["/usr/sbin/logrotate", "/sbin/logrotate"];

/// Lot 340: the cron daemons whose daily run starts logrotate where no
/// systemd timer does (`/etc/cron.daily/logrotate`), by exe basename in a
/// root-owned system tree ([`ExecIdentity::is_known_binary`](crate::posture::lineage::ExecIdentity::is_known_binary)).
const CRON_DAEMONS: &[&str] = &["cron", "crond", "anacron"];

/// Lot 340 (the review of #552, F1): the one invocation of logrotate a
/// scheduled rotation makes — the packaged `logrotate.service`'s
/// `ExecStart=` and `/etc/cron.daily/logrotate`'s command on every
/// distribution the agent supports (Debian, Ubuntu; Fedora's and upstream's
/// unit too): root's configuration, no option. `argv[0]` by its basename.
const LOGROTATE_ARGV: &[&str] = &["logrotate", "/etc/logrotate.conf"];

/// Lot 340 (the review of #552, F1): the script cron's daily run executes
/// for logrotate, through `run-parts` (root's directory).
const CRON_DAILY_LOGROTATE: &str = "/etc/cron.daily/logrotate";

/// The shells that run cron's command line and `/etc/cron.daily`'s scripts.
const CRON_SHELLS: &[&str] = &["sh", "dash", "bash"];

/// Lot 340 (the review of #552, F1): the most hops between `run-parts` and
/// the cron daemon PID 1 started — cron's own fork for the job and the
/// shell of its command line (`sh -c "… run-parts --report
/// /etc/cron.daily"`), with one to spare.
const CRON_HOPS_MAX: usize = 3;

/// Lot 340 (the alpha's daily false positives) — a log rotated by the
/// packaged `logrotate` under its timer or cron is recorded Low, not acted
/// on.
///
/// `logrotate` renames and recreates (or truncates) the logs it rotates,
/// `/var/log/wtmp` and `/var/log/btmp` among them, every day: NN-L-FIM-005
/// (a log modified, truncation suspected) and NN-L-FIM-019 (wtmp/btmp
/// written by a non-login process, a kill) were High on every host. The
/// verdict becomes Log + Low only when all of this holds, each from the
/// kernel's exec records (the review of #552, F1: an exemption no attacker
/// can obtain):
///
/// * the writer runs `logrotate` itself (no interpreter, no other program),
///   at its packaged path ([`LOGROTATE_EXES`]), and the image the kernel
///   executed is the file there — its device and inode
///   ([`AuthSessionTracker::ran_host_file`]): a copy, a renamed or a
///   replaced binary is not;
/// * as root (the exec's real uid), with exactly the packaged invocation
///   ([`LOGROTATE_ARGV`]: `logrotate /etc/logrotate.conf`) — no `-f`, no
///   `-s` state file, no configuration of the caller's;
/// * started as the system schedules it: forked by PID 1 (the kernel's fork
///   record, carried through systemd's executor — the `logrotate.service`
///   its timer starts), or by cron's daily run — the shell running
///   [`CRON_DAILY_LOGROTATE`], under `run-parts`, under at most
///   [`CRON_HOPS_MAX`] hops of cron's own fork and command-line shell, up
///   to a cron daemon PID 1 forked, every hop root's.
///
/// The review of #583 (F1): `logrotate -f` run by hand is recorded High,
/// never acted on (a kill mid-run leaves the rest of the logs half rotated)
/// — the drain's check of a log renamed AWAY, its content kept under the
/// new name (`FimEvent::renamed_away`), by the packaged logrotate (its
/// device and inode) as root, with options only `-f`/`--force`/`-v`/
/// `--verbose` and files only `/etc/logrotate.conf` or
/// `/etc/logrotate.d/<name>` in root-only directories.
///
/// Anything else keeps the rule's verdict: a non-logrotate writer that
/// truncates wtmp or btmp (High, the kill), `logrotate` run by hand from a
/// session with another configuration (`/tmp/evil.conf`), a state file of
/// its own (`-s`) or truncating in place (`copytruncate`), a rename OVER
/// the log (FIMR-004), anacron or cron run by hand with a crontab of the
/// caller's (`anacron -t /tmp/t`), a descendant of a cron `@reboot` entry,
/// a non-root logrotate, a copy of it. What this trusts: root's
/// configuration of logrotate (`/etc/logrotate.conf`, `/etc/logrotate.d`:
/// root's directories, which the default FIM paths do not watch) and root's
/// units and crontabs — a root that runs the packaged rotation under
/// `systemd-run` leaves a Low record of what the timer would have done.
pub struct LogRotation<H: PostureHost> {
    inner: Box<dyn Rule>,
    lineage: AuthSessionTracker<H>,
}

impl<H: PostureHost> LogRotation<H> {
    pub fn new(inner: Box<dyn Rule>, lineage: AuthSessionTracker<H>) -> Self {
        Self { inner, lineage }
    }

    /// `pid` runs the packaged logrotate itself — at its packaged path
    /// ([`LOGROTATE_EXES`]), the file the kernel executed is the file there
    /// ([`AuthSessionTracker::ran_host_file`]) — executed by root: its path.
    fn packaged_root_logrotate(
        &self,
        pid: u32,
        as_of: crate::posture::lineage::AsOf,
    ) -> Option<String> {
        use crate::posture::lineage::Runs;
        let id = self.lineage.exec_identity(pid, as_of)?;
        if id.runs != Runs::Inline || !LOGROTATE_EXES.iter().any(|p| id.exe == Path::new(p)) {
            return None;
        }
        let exe = id.exe.to_string_lossy().into_owned();
        (self.lineage.ran_host_file(pid, as_of, &exe)
            && self.lineage.exec_uid(pid, as_of) == Some(0))
        .then_some(exe)
    }

    /// How the packaged logrotate `pid` was started by the system's
    /// scheduler, or `None` (not the packaged logrotate, not root's packaged
    /// invocation, or not scheduled).
    fn scheduled_rotation(&self, pid: u32, as_of: crate::posture::lineage::AsOf) -> Option<String> {
        let exe = self.packaged_root_logrotate(pid, as_of)?;
        // the review of #552 (F1): root's packaged invocation, nothing else
        if !self.lineage.exec_argv_is(pid, as_of, LOGROTATE_ARGV) {
            return None;
        }
        if self.lineage.fork_parent(pid, as_of) == Some(1) {
            return Some(format!(
                "the packaged {exe} (its device and inode) as root with root's configuration, \
                 forked by PID 1 (its unit: the timer's logrotate.service)"
            ));
        }
        let hops = self.lineage.lineage_hops(pid, as_of)?;
        let (cron, daemon) = cron_daily_run(&hops)?;
        Some(format!(
            "the packaged {exe} (its device and inode) as root with root's configuration, \
             run by cron's daily run ({CRON_DAILY_LOGROTATE} under run-parts, under {} pid \
             {cron}, forked by PID 1)",
            daemon.display()
        ))
    }

    /// The review of #583 (F1): `fe` is a rotation by the packaged
    /// logrotate run by hand with root's configuration — the drain's check
    /// of the file put at the path after the watched one was renamed AWAY
    /// (`FimEvent::renamed_away`: the old content kept under its new name,
    /// `wtmp.1`), by the packaged logrotate as root
    /// ([`Self::packaged_root_logrotate`]), whose exec's options are only
    /// `-f`/`--force`/`-v`/`--verbose` and whose files are only root's
    /// configuration in root-only directories
    /// ([`AuthSessionTracker::exec_rotates_with_root_config`]). Its path.
    fn hand_rotation(&self, fe: &FimEvent, as_of: crate::posture::lineage::AsOf) -> Option<String> {
        if !fe.renamed_away || fe.op != FimOp::Modified {
            return None;
        }
        let exe = self.packaged_root_logrotate(fe.modifier_pid, as_of)?;
        self.lineage
            .exec_rotates_with_root_config(fe.modifier_pid, as_of)
            .then_some(exe)
    }
}

/// Lot 340 (the review of #552, F1): the lineage `hops` (the writer first)
/// is cron's daily run of logrotate — the shell running
/// [`CRON_DAILY_LOGROTATE`] right above the writer, `run-parts` above it,
/// then at most [`CRON_HOPS_MAX`] hops each a shell running its command
/// line or a fork of a cron daemon, up to a cron daemon whose exec PID 1
/// forked (the kernel's record) and whose parent is PID 1. Every hop's exec
/// was seen and is root's. The cron daemon's pid and executable.
fn cron_daily_run(hops: &[crate::posture::lineage::HopFacts]) -> Option<(u32, std::path::PathBuf)> {
    use crate::posture::lineage::Runs;
    let root = |h: &crate::posture::lineage::HopFacts| h.uid == Some(0);
    let script = hops.get(1)?;
    let run_parts = hops.get(2)?;
    if !root(script)
        || !script.cached
        || !script.id.is_known_binary(CRON_SHELLS)
        || script.id.runs != Runs::Script(CRON_DAILY_LOGROTATE.into())
    {
        return None;
    }
    if !root(run_parts)
        || !run_parts.cached
        || run_parts.id.runs != Runs::Inline
        || !run_parts.id.is_known_binary(&["run-parts"])
    {
        return None;
    }
    for (n, h) in hops.iter().enumerate().skip(3).take(CRON_HOPS_MAX + 1) {
        let cron = h.id.runs == Runs::Inline && h.id.is_known_binary(CRON_DAEMONS);
        // the command line of root's crontab (`sh -c "…"`: its inline code)
        let shell =
            matches!(h.id.runs, Runs::Code | Runs::Inline) && h.id.is_known_binary(CRON_SHELLS);
        if !root(h) || !(cron || shell) {
            return None;
        }
        if cron && h.cached && h.fork_parent == 1 && h.ppid == 1 && n + 1 == hops.len() {
            return Some((h.pid, h.id.exe.clone()));
        }
    }
    None
}

impl<H: PostureHost> Rule for LogRotation<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        let Event::Fim(fe) = event else {
            return Some(verdict);
        };
        let as_of = crate::posture::lineage::AsOf::judged(fe.timestamp_ns);
        let Some(how) = self.scheduled_rotation(fe.modifier_pid, as_of) else {
            // the review of #583 (F1): by hand — High, recorded, never a
            // kill (the rotation renames one log at a time: a kill would
            // leave the rest half rotated)
            let Some(exe) = self.hand_rotation(fe, as_of) else {
                return Some(verdict);
            };
            return Some(Verdict {
                action: ResponseAction::Log,
                severity: if verdict.severity == Severity::Critical {
                    Severity::High
                } else {
                    verdict.severity
                },
                reasoning: format!(
                    "{} [a log rotated by hand by the packaged {exe} (its device and inode) as \
                     root with root's configuration only, renamed away — its content kept \
                     under its new name: recorded, not killed]",
                    verdict.reasoning
                ),
                ..verdict
            });
        };
        Some(Verdict {
            action: ResponseAction::Log,
            severity: Severity::Low,
            reasoning: format!(
                "{} [a scheduled log rotation by {how}: recorded Low, not acted on]",
                verdict.reasoning
            ),
            ..verdict
        })
    }
}

/// Lot 2.8j: where the distributions install libutempter's helper — the
/// setgid `utmp` program that `script`, `tmux`, `screen` and terminal
/// emulators run to add and remove the login record of their pseudo-terminal
/// (Fedora, RHEL and AlmaLinux; Debian and Ubuntu, multiarch; openSUSE and
/// Arch).
pub const UTEMPTER_EXES: &[&str] = &[
    "/usr/libexec/utempter/utempter",
    "/usr/lib/x86_64-linux-gnu/utempter/utempter",
    "/usr/lib/aarch64-linux-gnu/utempter/utempter",
    "/usr/lib/utempter/utempter",
];

/// Lot 2.8j (AlmaLinux 9, the lab of lot 2.8e: NN-L-FIM-019 High on
/// `utempter`) — libutempter's helper appending its login records is no
/// tamper.
///
/// `script -qec` (the terminal an operator gives `install.sh`), `tmux`,
/// `screen` and terminal emulators run the packaged `utempter`, which
/// appends the login record of their pseudo-terminal to `/var/log/wtmp`
/// (an `add`, then a `del`: each a whole record). It is not in the login
/// machinery [`OwnClient`] exempts by name, so every such terminal drew
/// NN-L-FIM-019 High and a kill of the helper — under `enforcing`, the
/// terminal's own helper. The write has no verdict when both hold:
///
/// - the writer executed the helper (a binary, no interpreter) at its
///   packaged path ([`UTEMPTER_EXES`]), and the image the kernel
///   executed is the file there — its device and inode
///   ([`AuthSessionTracker::ran_host_file`]): a copy, a renamed or a
///   replaced binary is not;
/// - the write grew the file by whole login records since the drain last
///   read it ([`super::unit_writers::appended_whole_records`]): what the
///   helper writes. A truncation, a rewrite of the same size or a part of a
///   record keeps the High kill, whoever wrote it.
///
/// - the review of #690 (F4a): the kernel's record says the helper made
///   EVERY write since the file's last record ([`FimEvent::one_writer`]):
///   the drain credits a mark's last writer with all of it, so a rewrite of
///   earlier records by another process followed by the helper's append
///   (one `script -qc true /dev/null`) is no helper's append.
///
/// What it trusts: the packaged helper only appends the record of the
/// caller's own pseudo-terminal; erasing or rewriting earlier records — the
/// tamper NN-L-FIM-019 is for — is no append. Residual: the marker's (a
/// write racing another's can be lost from it); a login's own write in the
/// same mark as a terminal's helper keeps the record (two writers).
pub struct UtmpHelperAppend<H: PostureHost> {
    inner: Box<dyn Rule>,
    lineage: AuthSessionTracker<H>,
}

impl<H: PostureHost> UtmpHelperAppend<H> {
    pub fn new(inner: Box<dyn Rule>, lineage: AuthSessionTracker<H>) -> Self {
        Self { inner, lineage }
    }

    /// `fe` is the packaged `utempter`'s append of whole records.
    fn helper_append(&self, fe: &FimEvent) -> bool {
        use crate::posture::lineage::AsOf;
        if !fe.one_writer || !super::unit_writers::appended_whole_records(fe) {
            return false;
        }
        let as_of = AsOf::judged(fe.timestamp_ns);
        let Some(id) = self.lineage.exec_identity(fe.modifier_pid, as_of) else {
            return false;
        };
        let exe = id.exe.to_string_lossy();
        UTEMPTER_EXES.contains(&exe.as_ref())
            && self.lineage.ran_host_file(fe.modifier_pid, as_of, &exe)
    }
}

impl<H: PostureHost> Rule for UtmpHelperAppend<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        match event {
            Event::Fim(fe) if self.helper_append(fe) => None,
            _ => Some(verdict),
        }
    }
}

/// Lot 2.8j: where the distributions install dracut's installer helper.
pub const DRACUT_INSTALL_EXES: &[&str] = &[
    "/usr/lib/dracut/dracut-install",
    "/lib/dracut/dracut-install",
];

/// Lot 2.8j: the staging directory dracut builds an image in
/// (`mktemp -d -p "$TMPDIR" -t dracut.XXXXXX`, `$TMPDIR` its `tmpdir`,
/// `/var/tmp` by default, or `/tmp`; dracut-ng's template is
/// `dracut.dXXXXXX` — Ubuntu 26.04's dracut 110, measured in the lab:
/// `/var/tmp/dracut.dWP9CVF`) and the image's root under it: `fe`'s path
/// lies in `<tmp>/dracut.<6 letters or digits>/initramfs/` or
/// `<tmp>/dracut.d<6 letters or digits>/initramfs/`. The staging
/// directory, for the caller to check it is root's.
pub fn dracut_staging_dir(path: &str) -> Option<&str> {
    let rest = ["/var/tmp/", "/tmp/"]
        .iter()
        .find_map(|t| path.strip_prefix(t).map(|r| (t.len(), r)))?;
    let (tmp_len, rest) = rest;
    let name = rest.strip_prefix("dracut.")?;
    let (suffix, image) = name.split_at(name.find('/')?);
    // mktemp's six random letters or digits, after dracut-ng's `d`
    let random = match suffix.len() {
        6 => suffix,
        7 => suffix.strip_prefix('d')?,
        _ => return None,
    };
    if !random.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let file = image.strip_prefix("/initramfs/")?;
    if file.is_empty()
        || file
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return None;
    }
    path.get(..tmp_len + "dracut.".len() + suffix.len())
}

/// Lot 2.8j (AlmaLinux 9, the labs of lots 2.8g and 2.8h: NN-L-FIM-025
/// High, a `StripFileCapability`, on
/// `/var/tmp/dracut.*/initramfs/usr/bin/arping`) — dracut copying a host
/// binary with its file capability into the image it builds.
///
/// `dracut-install` copies each binary the image needs with its extended
/// attributes, so `arping`'s `cap_net_raw` comes along into the staging
/// tree: NN-L-FIM-025 recorded a grant and stripped it from the image's
/// copy at every initramfs built outside a package transaction (a kernel
/// install's is one: Low there). The grant has no verdict when all of this
/// holds:
///
/// - the file lies in dracut's staging tree ([`dracut_staging_dir`]:
///   `<tmp>/dracut.XXXXXX/initramfs/…`) and that staging directory is
///   root's and open to no one else
///   ([`AuthSessionTracker::is_root_private_host_dir`]: the 0700 `mktemp
///   -d` makes; the review of #690, F4b: a 0755 one root prepared would
///   leave the copy within every user's reach);
/// - the writer runs dracut's helper itself at its packaged path
///   ([`DRACUT_INSTALL_EXES`]: the image the kernel executed is the file
///   there, [`AuthSessionTracker::ran_host_file`]), executed by root — or
///   (the review of #690, F5: the helper's fallback when the file system
///   cannot clone, ext4's) the packaged `cp` ([`DRACUT_CP_EXES`], by its
///   file too, as root) that such a run forked and executed directly
///   ([`AuthSessionTracker::fork_parent`]);
/// - the capability is one a package gives its own helpers
///   ([`super::file_caps::package_may_lower`]: `cap_net_raw`,
///   `cap_net_admin`, …), on the host's namespace (a namespaced grant is
///   the rule's own record).
///
/// Anything else keeps the rule's verdict: a grant of a capability
/// equivalent to root (`cap_setuid`, `cap_sys_admin`, every capability) in
/// that tree, a grant by another program (`setcap`, a `cp` the helper did
/// not run, python) or a copy of the helper, a file outside the image's
/// root, a staging directory another account can write or reach. What it trusts: root's run of the packaged
/// helper copies files with the capabilities they already carry on the
/// host, into a directory only root can reach.
/// Lot 2.8j (the review of #690, F5): where the distributions install
/// coreutils' `cp`, which `dracut-install` runs (`execlp`) when it cannot
/// clone a file.
pub const DRACUT_CP_EXES: &[&str] = &["/usr/bin/cp", "/bin/cp"];

/// Where the distributions install the `strip` dracut runs on the files it
/// staged: elfutils' (which it prefers) and binutils'.
pub const DRACUT_STRIP_EXES: &[&str] = &["/usr/bin/eu-strip", "/usr/bin/strip"];

/// `path`, written by `pid` as of `as_of`, lies in dracut's staging tree
/// ([`dracut_staging_dir`]) whose staging directory is root's and open to
/// no one else, and `pid` runs a packaged `strip` ([`DRACUT_STRIP_EXES`],
/// by the file the kernel executed), executed by root: dracut (106 and
/// later, dracut-ng) rewriting in place each file it staged.
pub fn dracut_strip_write<H: PostureHost>(
    lineage: &AuthSessionTracker<H>,
    pid: u32,
    as_of: crate::posture::lineage::AsOf,
    path: &str,
) -> bool {
    dracut_staging_dir(path).is_some_and(|d| lineage.is_root_private_host_dir(d))
        && lineage.exec_uid(pid, as_of) == Some(0)
        && DRACUT_STRIP_EXES
            .iter()
            .any(|p| lineage.ran_host_file(pid, as_of, p))
}

pub struct InitramfsStagingCopy<H: PostureHost> {
    inner: Box<dyn Rule>,
    lineage: AuthSessionTracker<H>,
}

impl<H: PostureHost> InitramfsStagingCopy<H> {
    pub fn new(inner: Box<dyn Rule>, lineage: AuthSessionTracker<H>) -> Self {
        Self { inner, lineage }
    }

    /// `fe` is dracut's own copy of a capability into its image.
    fn dracut_copy(&self, fe: &FimEvent) -> bool {
        use crate::posture::lineage::AsOf;
        // a grant's capability (the rule judges no other operation)
        let Some(cap) = fe.capability else {
            return false;
        };
        if cap.namespaced || !super::file_caps::package_may_lower(cap.permitted) {
            return false;
        }
        let Some(staging) = dracut_staging_dir(&fe.path) else {
            return false;
        };
        if !self.lineage.is_root_private_host_dir(staging) {
            return false;
        }
        let as_of = AsOf::judged(fe.timestamp_ns);
        let pid = fe.modifier_pid;
        if self.root_runs(pid, as_of, DRACUT_INSTALL_EXES) {
            return true;
        }
        // the review of #690 (F5): the helper's `cp`, forked and executed
        // directly by a verified run of it
        self.root_runs(pid, as_of, DRACUT_CP_EXES)
            && self.lineage.fork_parent(pid, as_of).is_some_and(|helper| {
                self.lineage.parent_identity(pid, as_of).is_some_and(|p| {
                    DRACUT_INSTALL_EXES.contains(&p.exe.to_string_lossy().as_ref())
                }) && self.root_runs(helper, as_of, DRACUT_INSTALL_EXES)
            })
    }

    /// `pid` runs, as of `as_of`, one of `exes` (the host's file at that
    /// path, by the image the kernel executed), executed by root.
    fn root_runs(&self, pid: u32, as_of: crate::posture::lineage::AsOf, exes: &[&str]) -> bool {
        let Some(id) = self.lineage.exec_identity(pid, as_of) else {
            return false;
        };
        let exe = id.exe.to_string_lossy();
        exes.contains(&exe.as_ref())
            && self.lineage.ran_host_file(pid, as_of, &exe)
            && self.lineage.exec_uid(pid, as_of) == Some(0)
    }
}

impl<H: PostureHost> Rule for InitramfsStagingCopy<H> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }
    fn name(&self) -> &'static str {
        self.inner.name()
    }
    fn category(&self) -> &'static str {
        self.inner.category()
    }
    fn attack(&self) -> &'static [AttackRef] {
        self.inner.attack()
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let verdict = self.inner.evaluate(event)?;
        match event {
            Event::Fim(fe) if self.dracut_copy(fe) => None,
            _ => Some(verdict),
        }
    }
}

/// Lot 340: NN-L-FIM-005 and NN-L-FIM-019 as the rule set wires them — in
/// [`LogRotation`] (and -019 in [`OwnClient`] over the login machinery;
/// lot 2.8j: in [`UtmpHelperAppend`] for libutempter's helper) — for
/// [`fim_rules_with_lineage`] and its tests.
pub(crate) fn log_rules<H: PostureHost>(
    syslog_uid: Option<u32>,
    lineage: &AuthSessionTracker<H>,
) -> [Box<dyn Rule>; 2] {
    let rotated = |rule: Box<dyn Rule>| -> Box<dyn Rule> {
        Box::new(LogRotation::new(rule, lineage.clone()))
    };
    [
        rotated(Box::new(NnLFim005LogTruncated::new(syslog_uid))),
        rotated(Box::new(OwnClient::new(
            // lot 2.8j: libutempter's packaged helper appending its records
            Box::new(UtmpHelperAppend::new(
                Box::new(NnLFim019WtmpBtmpTampered),
                lineage.clone(),
            )),
            LOGIN_RECORD_WRITERS,
            lineage.clone(),
        ))),
    ]
}

/// The FIM rule set with a live `/proc`-backed lineage tracker for the
/// package-manager carve-out ([`PackageManaged`]). Production threads the
/// agent's shared tracker through [`fim_rules_with_lineage`] instead, so
/// spawn events feed the cache the carve-out reads.
pub fn fim_rules<H: DecisionHost>(
    installer_override: Arc<H::InstallerWindow>,
) -> Vec<Box<dyn Rule>> {
    fim_rules_with_lineage::<H>(installer_override, AuthSessionTracker::with_proc())
}

/// The FIM rule set. The rules a package transaction legitimately trips
/// (system binaries, setuid binaries, kernel and PAM modules, sensitive
/// configs, cron drop-ins, systemd units and timers) are wrapped in
/// [`PackageManaged`] over `lineage`, and the configuration and scheduling
/// ones also in [`InteractiveAdmin`]. The credential and login-record rules
/// are wrapped in [`OwnClient`], and the account-file rules (NN-L-FIM-003,
/// -018) in [`AccountTool`]; lot 340: the log rules NN-L-FIM-005 and -019
/// in [`LogRotation`]. Order and ids are unchanged.
pub fn fim_rules_with_lineage<H: DecisionHost>(
    installer_override: Arc<H::InstallerWindow>,
    lineage: AuthSessionTracker<H>,
) -> Vec<Box<dyn Rule>> {
    // the review of #574 (F2): snapd's identity reads its process's cgroup
    // and the kernel's marks, as the per-rule policy's exemptions do
    let facts = H::actor_facts(Path::new(H::PROC_ROOT));
    let pkg = |rule: Box<dyn Rule>| -> Box<dyn Rule> {
        Box::new(PackageManaged::new(rule, lineage.clone()))
    };
    let own = |rule: Box<dyn Rule>, clients: &'static [&'static str]| -> Box<dyn Rule> {
        Box::new(OwnClient::new(rule, clients, lineage.clone()))
    };
    let acct = |rule: Box<dyn Rule>| -> Box<dyn Rule> {
        Box::new(AccountTool::new(rule, lineage.clone()))
    };
    // Outside the package carve-out, so `sudo apt install` keeps its Log +
    // Low (an inner Log passes through unchanged).
    let admin = |rule: Box<dyn Rule>| -> Box<dyn Rule> {
        Box::new(InteractiveAdmin::new(pkg(rule), lineage.clone()))
    };
    // NN-L-FIM-005's rsyslogd-append carve-out (FP-1) needs the host's
    // `syslog` uid. Resolve it once here (a /etc/passwd parse) instead
    // of per-event; `None` on a host without the user → the carve-out
    // simply never applies and the rule fires as before.
    let syslog_uid = resolve_uid_by_name("syslog");
    let [fim005, fim019] = log_rules(syslog_uid, &lineage);
    vec![
        // Critical first — fire on the worst-case signals
        // before any High/Medium rule has a chance to match.
        Box::new(NnLFim010RansomwareExtensionRename::default()),
        pkg(Box::new(NnLFim001SystemBinaryModified::<H>::new(
            Arc::clone(&installer_override),
        ))),
        pkg(Box::new(NnLFim002NewSuidBinary)),
        // Lot 352: the whole module tree — a package transaction's writes
        // coalesced, depmod's indexes recorded
        Box::new(KmodTreeWrites::new(
            pkg(Box::new(NnLFim008KernelModuleModified)),
            lineage.clone(),
        )),
        // High next.
        admin(acct(Box::new(NnLFim003SensitiveConfigModified))),
        Box::new(NnLFim004AuthorizedKeysModified),
        // Lot 340: a scheduled rotation by the packaged logrotate, Low.
        fim005,
        // Lot 283b: outside the carve-outs, the kill held (`SwitchHeld`).
        Box::new(SwitchHeld::new(
            admin(Box::new(NnLFim007CronDropInCreated::with_fresh_window())),
            FIM_007_KILL,
        )),
        // Lot 367 (F3b-5): snapd's own units by the host's snapd, Low.
        // Lot 376: a package transaction's Low records coalesced per process.
        Box::new(SwitchHeld::new(
            Box::new(TransactionCoalesced::new(
                admin(Box::new(SnapdOwnUnits::new(
                    Box::new(NnLFim009SystemdUnitDropped::<H>::new(Arc::clone(
                        &installer_override,
                    ))),
                    lineage.clone(),
                    facts,
                ))),
                lineage.clone(),
            )),
            FIM_009_KILL,
        )),
        // C5.3 — cloud credential read family. Same High
        // tier as the rest of the credential-access bucket
        // (NN-L-FIM-003 sensitive config / NN-L-FIM-004
        // authorized_keys).
        own(Box::new(NnLFim011AwsCredsRead), AWS_CLIENTS),
        own(Box::new(NnLFim012AzureCredsRead), AZURE_CLIENTS),
        own(Box::new(NnLFim013GcpCredsRead), GCP_CLIENTS),
        own(Box::new(NnLFim014DockerCredsRead), DOCKER_CLIENTS),
        // Tappa 10.5 D3 — Critical first.
        pkg(Box::new(NnLFim021PamModuleModified)),
        Box::new(NnLFim022LdSoPreloadModified),
        // Tappa 9.5.1 — anti-tamper bait, Critical.
        Box::new(NnLFim024AntiTamperHoneypotModified::with_self_pid()),
        // D3 High tier.
        own(Box::new(NnLFim015BrowserCredsAccessed), BROWSER_CLIENTS),
        own(
            Box::new(NnLFim016PasswordManagerDbAccessed),
            PASSWORD_MANAGER_CLIENTS,
        ),
        own(Box::new(NnLFim017GpgKeyringAccessed), GPG_CLIENTS),
        own(
            acct(Box::new(NnLFim018LastlogTampered)),
            LOGIN_RECORD_WRITERS,
        ),
        fim019,
        admin(Box::new(NnLFim023SystemdTimerCreated)),
        // Review 86 — a file capability grant, undone; lot 373 (the review
        // of #580, F1): one beyond the narrow set stays High in a package
        // transaction.
        Box::new(InteractiveAdmin::new(
            Box::new(
                PackageManaged::new(
                    // lot 2.8j: dracut's own copy into the image it builds
                    Box::new(InitramfsStagingCopy::new(
                        Box::new(NnLFim025FileCapabilityGranted::<H>::new(installer_override)),
                        lineage.clone(),
                    )),
                    lineage.clone(),
                )
                .with_floor(|fe| {
                    super::file_caps::grant_beyond_package(fe)
                        .map(|names| format!("a grant of {names}"))
                }),
            ),
            lineage.clone(),
        )),
        // Lot 285 — kmod's configuration, recorded.
        Box::new(NnLFim026ModprobeConfigWritten::<H>::new(lineage.clone())),
        // Medium last.
        Box::new(NnLFim006OperatorBinaryModified),
        Box::new(NnLFim020ShellHistoryCleared),
    ]
}

// ── tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    // R08b (lab PR 251): on the portable test host.
    use crate::posture::host::testing::TestHost as H;
    type AuthSessionTracker = crate::posture::lineage::AuthSessionTracker<H>;
    type NnLFim001SystemBinaryModified = super::NnLFim001SystemBinaryModified<H>;
    type NnLFim009SystemdUnitDropped = super::NnLFim009SystemdUnitDropped<H>;
    type NnLFim025FileCapabilityGranted = super::NnLFim025FileCapabilityGranted<H>;
    type PackageManaged = super::PackageManaged<H>;
    use crate::decision::host::DecisionHost;
    use nn_model::telemetry::FimEvent;
    use std::collections::HashMap;
    fn fim_rules(
        installer_override: Arc<crate::posture::host::testing::TestWindow>,
    ) -> Vec<Box<dyn Rule>> {
        super::fim_rules::<H>(installer_override)
    }

    fn fim_event(op: FimOp, path: &str) -> Event {
        Event::Fim(FimEvent {
            timestamp_ns: 1_700_000_000_000_000_000,
            path: path.to_string(),
            op,
            new_sha256: Some([0xAA; 32]),
            baseline_sha256: Some([0xBB; 32]),
            new_size: None,
            baseline_size: None,
            modifier_exe: None,
            modifier_pid: 42,
            modifier_uid: 0,
            modifier_comm: "attacker".to_string(),
            dest_path: None,
            child_truncated: false,
            wide_coverage: false,
            owner_uid: None,
            reader_dac_capable: false,
            capability: None,
            attrs: None,
            file_key: None,
            is_dir: false,
            moved_in: false,
            appends_only: false,
            one_writer: false,
            truncated_by_another: false,
            unchanged_since_read: false,
            renamed_away: false,
            modifier_start: 0,
        })
    }

    /// NN-L-FIM-005 carve-out helper: a `Modified` event on a log
    /// path with the writer-identity + size fields the rsyslogd-append
    /// exemption inspects. `exe`/`uid`/`new`/`base` let each test dial
    /// exactly which of the three carve-out conditions hold.
    fn fim_log_modify(
        path: &str,
        exe: Option<&str>,
        uid: u32,
        new: Option<u64>,
        base: Option<u64>,
    ) -> Event {
        Event::Fim(FimEvent {
            timestamp_ns: 1_700_000_000_000_000_000,
            path: path.to_string(),
            op: FimOp::Modified,
            new_sha256: Some([0xAA; 32]),
            baseline_sha256: Some([0xBB; 32]),
            new_size: new,
            baseline_size: base,
            modifier_exe: exe.map(str::to_string),
            modifier_pid: 4242,
            modifier_uid: uid,
            modifier_comm: "rsyslogd".to_string(),
            dest_path: None,
            child_truncated: false,
            wide_coverage: false,
            owner_uid: None,
            reader_dac_capable: false,
            capability: None,
            attrs: None,
            file_key: None,
            is_dir: false,
            moved_in: false,
            appends_only: false,
            one_writer: false,
            truncated_by_another: false,
            unchanged_since_read: false,
            renamed_away: false,
            modifier_start: 0,
        })
    }

    /// Polish #3 helper: construct a `Renamed` event with both
    /// src and dest paths populated. Used by the new NN-L-FIM-010
    /// dest-aware tests.
    fn fim_renamed_with_dest(src: &str, dest: &str) -> Event {
        Event::Fim(FimEvent {
            timestamp_ns: 1_700_000_000_000_000_000,
            path: src.to_string(),
            op: FimOp::Renamed,
            new_sha256: None,
            baseline_sha256: Some([0xBB; 32]),
            new_size: None,
            baseline_size: None,
            modifier_exe: None,
            modifier_pid: 42,
            modifier_uid: 0,
            modifier_comm: "attacker".to_string(),
            dest_path: Some(dest.to_string()),
            child_truncated: false,
            wide_coverage: false,
            owner_uid: None,
            reader_dac_capable: false,
            capability: None,
            attrs: None,
            file_key: None,
            is_dir: false,
            moved_in: false,
            appends_only: false,
            one_writer: false,
            truncated_by_another: false,
            unchanged_since_read: false,
            renamed_away: false,
            modifier_start: 0,
        })
    }

    /// BUG-022 — rule-side: FIM-008 fires on a `Created` `.ko` (the
    /// drop, not just in-place modify), and FIM-021/023 fire on a
    /// `child_truncated` leaf even though the `.so` / `.timer` suffix
    /// was lost to truncation (a >63-byte leaf must not be a bypass).
    #[test]
    fn bug022_created_kmod_and_truncated_suffix_rules_fire() {
        // FIM-008 on a Created module drop (was Modified-only → dead).
        assert!(
            NnLFim008KernelModuleModified
                .evaluate(&fim_event(FimOp::Created, "/lib/modules/6.8.0/evil.ko"))
                .is_some()
        );

        // A Created event in a watched dir whose leaf was truncated
        // (no verifiable suffix survives).
        let truncated = |path: &str| -> Event {
            match fim_event(FimOp::Created, path) {
                Event::Fim(mut fe) => {
                    fe.child_truncated = true;
                    Event::Fim(fe)
                }
                other => other,
            }
        };

        assert!(
            NnLFim021PamModuleModified
                .evaluate(&truncated(
                    "/usr/lib/x86_64-linux-gnu/security/loooong-no-suffix"
                ))
                .is_some()
        );
        assert!(
            NnLFim023SystemdTimerCreated
                .evaluate(&truncated("/etc/systemd/system/loooong-no-suffix"))
                .is_some()
        );

        // Control: a NON-truncated leaf without the suffix must NOT
        // fire — truncation is the only suffix bypass.
        assert!(
            NnLFim021PamModuleModified
                .evaluate(&fim_event(
                    FimOp::Created,
                    "/usr/lib/x86_64-linux-gnu/security/readme.txt"
                ))
                .is_none()
        );

        // Control: a truncated leaf OUTSIDE the rule's dir gate must NOT
        // fire — `child_truncated` is AND-gated by the dir match
        // (`contains("/security/")`), never global. A long filename
        // anywhere else must not be a false positive.
        assert!(
            NnLFim021PamModuleModified
                .evaluate(&truncated("/tmp/loooong-attacker-name-no-dir-match"))
                .is_none()
        );
    }

    // ── universal: FIM rules return None for non-FIM events ─────

    #[test]
    fn fim_rules_ignore_non_fim_events() {
        let proc_event = Event::ProcessSpawn {
            pid: 1,
            ppid: 0,
            uid: 0,
            gid: 0,
            comm: "x".to_string(),
            filename: "/usr/bin/sshd".to_string(),
            timestamp_ns: 0,
            argv: Vec::new(),
            parent_comm: String::new(),
            parent_start_ns: 0,
            start_ns: 0,
            parent_is_kthread: false,
            exe: Default::default(),
            argv_truncated: false,
            filename_truncated: false,
            stdio: Default::default(),
        };
        for rule in fim_rules(H::inert_installer_window()) {
            assert!(
                rule.evaluate(&proc_event).is_none(),
                "rule {} must not fire on ProcessSpawn",
                rule.id()
            );
        }
    }

    // ── NN-L-FIM-001 ────────────────────────────────────────────

    /// Lot 352: a module tree under `/usr/lib/` (as the file-open sensor
    /// names it on a merged-`/usr` system) is NN-L-FIM-008's ground, not a
    /// second Critical of NN-L-FIM-001; the rest of `/usr/lib/` is still
    /// FIM-001's.
    #[test]
    fn fim001_leaves_the_module_tree_to_fim008() {
        let r = NnLFim001SystemBinaryModified::new(H::inert_installer_window());
        let tree = "/usr/lib/modules/6.8.0-1-generic/kernel/fs/x.ko";
        assert!(r.evaluate(&fim_event(FimOp::Modified, tree)).is_none());
        assert!(
            NnLFim008KernelModuleModified
                .evaluate(&fim_event(FimOp::Modified, tree))
                .is_some()
        );
        assert!(
            r.evaluate(&fim_event(FimOp::Modified, "/usr/lib/systemd/systemd"))
                .is_some()
        );
    }

    #[test]
    fn fim001_fires_on_system_binary_modified() {
        let r = NnLFim001SystemBinaryModified::new(H::inert_installer_window());
        for path in &["/usr/sbin/sshd", "/bin/bash", "/usr/bin/sudo", "/sbin/init"] {
            let v = r
                .evaluate(&fim_event(FimOp::Modified, path))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.action, ResponseAction::KillProcessTree);
            assert_eq!(v.severity, Severity::Critical);
            assert_eq!(v.event_filename, *path);
        }
    }

    #[test]
    fn fim001_does_not_fire_on_user_binary_modified() {
        let r = NnLFim001SystemBinaryModified::new(H::inert_installer_window());
        // /usr/local/bin/ is NN-L-FIM-006's territory; 001 must NOT fire.
        assert!(
            r.evaluate(&fim_event(FimOp::Modified, "/usr/local/bin/x"))
                .is_none()
        );
        // /home/ definitely not.
        assert!(
            r.evaluate(&fim_event(FimOp::Modified, "/home/u/bin/x"))
                .is_none()
        );
    }

    #[test]
    fn fim001_does_not_fire_on_non_modified_op() {
        let r = NnLFim001SystemBinaryModified::new(H::inert_installer_window());
        // Deleted of a system binary is alarming but caught by
        // a different rule (or none in V1.0); 001 only handles
        // Modified.
        assert!(
            r.evaluate(&fim_event(FimOp::Deleted, "/usr/bin/sshd"))
                .is_none()
        );
        assert!(
            r.evaluate(&fim_event(FimOp::Created, "/usr/bin/sshd"))
                .is_none()
        );
    }

    // ── NN-L-FIM-002 ────────────────────────────────────────────

    #[test]
    fn fim002_kills_a_watched_inode_linked_into_a_user_writable_dir() {
        let r = NnLFim002NewSuidBinary;
        for path in &["/tmp/.x", "/var/tmp/y", "/dev/shm/z", "/home/u/.x"] {
            let v = r
                .evaluate(&fim_event(FimOp::Linked, path))
                .unwrap_or_else(|| panic!("expected fire on (Linked, {path})"));
            assert_eq!(v.severity, Severity::Critical);
            assert_eq!(v.action, ResponseAction::KillProcessTree);
        }
    }

    /// External audit FIMR-006: a file created in a watched /home profile
    /// directory (a browser's temporary file) is recorded, not killed.
    #[test]
    fn fim002_records_a_file_created_in_a_watched_user_writable_dir() {
        let r = NnLFim002NewSuidBinary;
        for path in &[
            "/home/alice/.mozilla/firefox/x.default/sessionstore.jsonlz4.tmp",
            "/home/alice/.gnupg/.#lk0x0000561d.host.4242",
            "/tmp/.x",
            "/dev/shm/z",
        ] {
            let v = r
                .evaluate(&fim_event(FimOp::Created, path))
                .unwrap_or_else(|| panic!("expected a record on (Created, {path})"));
            assert_eq!(v.action, ResponseAction::Log, "{path}");
            assert_eq!(v.severity, Severity::Medium, "{path}");
        }
    }

    #[test]
    fn fim002_does_not_fire_on_modified_or_non_user_writable() {
        let r = NnLFim002NewSuidBinary;
        // Modified op never fires 002.
        assert!(r.evaluate(&fim_event(FimOp::Modified, "/tmp/.x")).is_none());
        // Created in system path NOT user-writable — 001 territory.
        assert!(
            r.evaluate(&fim_event(FimOp::Created, "/usr/bin/y"))
                .is_none()
        );
        // Linked into /etc/ — possibly a different rule, NOT 002.
        assert!(
            r.evaluate(&fim_event(FimOp::Linked, "/etc/cron.d/x"))
                .is_none()
        );
    }

    /// Lot 352 (pre-alpha Phase 4, FIM-002): `ln /usr/bin/passwd
    /// /var/tmp/nn-link` — the event names the watched source in `path` and
    /// the new link, as the kernel walked it, in `dest_path`: the link is
    /// judged where it is. A link elsewhere (a backup tree), one of a path
    /// the mount table does not place but whose filesystem path is
    /// user-writable, and one deeper than the walk (its directory not known:
    /// judged as user-writable).
    #[test]
    fn fim002_judges_the_new_link_s_path() {
        let r = NnLFim002NewSuidBinary;
        let link = |dest: &str| {
            let mut e = fim_event(FimOp::Linked, "/usr/bin/passwd");
            if let Event::Fim(fe) = &mut e {
                fe.dest_path = Some(dest.to_string());
            }
            e
        };
        let v = r.evaluate(&link("/var/tmp/nn-link")).expect("fires");
        assert_eq!(v.severity, Severity::Critical);
        assert_eq!(v.action, ResponseAction::KillProcessTree);
        assert!(
            v.reasoning.contains("/var/tmp/nn-link"),
            "the link is named"
        );
        assert!(
            r.evaluate(&link("/backup/daily.0/usr/bin/passwd"))
                .is_none()
        );
        assert!(r.evaluate(&link("mnt[8:1:2]/tmp/x")).is_some());
        assert!(r.evaluate(&link("mnt[8:1:2]/srv/x")).is_none());
        let cut = format!("{}/a/b/x", nn_model::path_text::CUT_MARK);
        let v = r.evaluate(&link(&cut)).expect("a cut walk fails closed");
        assert_eq!(v.severity, Severity::Critical);
        // only a link's walk: a Created of a cut path is judged by its path
        assert!(r.evaluate(&fim_event(FimOp::Created, &cut)).is_none());
        // without the walk (an older record) the source is judged, as before
        assert!(
            r.evaluate(&fim_event(FimOp::Linked, "/usr/bin/passwd"))
                .is_none()
        );
        // a Created keeps its path (the dest is a rename's)
        let mut created = fim_event(FimOp::Created, "/etc/x");
        if let Event::Fim(fe) = &mut created {
            fe.dest_path = Some("/tmp/y".to_string());
        }
        assert!(r.evaluate(&created).is_none());
    }

    // ── NN-L-FIM-003 ────────────────────────────────────────────

    #[test]
    fn fim003_fires_on_sensitive_config_modified() {
        let r = NnLFim003SensitiveConfigModified;
        for path in &[
            "/etc/passwd",
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/ssh/sshd_config",
            "/etc/pam.d/sshd",
            "/etc/pam.d/sudo",
        ] {
            let v = r
                .evaluate(&fim_event(FimOp::Modified, path))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.severity, Severity::High);
            assert_eq!(v.action, ResponseAction::KillProcess);
        }
    }

    #[test]
    fn fim003_does_not_fire_on_arbitrary_etc_file() {
        let r = NnLFim003SensitiveConfigModified;
        // /etc/hostname is on /etc/ but not in the exact list.
        assert!(
            r.evaluate(&fim_event(FimOp::Modified, "/etc/hostname"))
                .is_none()
        );
        // /etc/shadow- (the backup file with trailing dash) is
        // an exact-match miss — operators may legitimately
        // rename shadow + shadow- during password ops; rule
        // 003 only fires on the exact /etc/shadow.
        assert!(
            r.evaluate(&fim_event(FimOp::Modified, "/etc/shadow-"))
                .is_none()
        );
    }

    // ── NN-L-FIM-004 ────────────────────────────────────────────

    #[test]
    fn fim004_fires_on_authorized_keys_modified() {
        let r = NnLFim004AuthorizedKeysModified;
        for path in &[
            "/root/.ssh/authorized_keys",
            "/home/alice/.ssh/authorized_keys",
            "/var/lib/postgres/.ssh/authorized_keys",
        ] {
            let v = r
                .evaluate(&fim_event(FimOp::Modified, path))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.severity, Severity::High);
        }
    }

    /// External audit FIMR-007: every file sshd reads keys from.
    #[test]
    fn fim004_fires_on_authorized_keys2_and_etc_ssh_forms() {
        let r = NnLFim004AuthorizedKeysModified;
        for p in [
            "/root/.ssh/authorized_keys2",
            "/home/u/.ssh/authorized_keys2",
            "/etc/ssh/authorized_keys",
            "/etc/ssh/authorized_keys/alice",
        ] {
            assert!(r.evaluate(&fim_event(FimOp::Modified, p)).is_some(), "{p}");
            assert!(r.evaluate(&fim_event(FimOp::Created, p)).is_some(), "{p}");
        }
    }

    #[test]
    fn fim004_does_not_fire_on_other_ssh_files() {
        let r = NnLFim004AuthorizedKeysModified;
        for p in [
            // known_hosts isn't a backdoor surface.
            "/root/.ssh/known_hosts",
            "/root/.ssh/authorized_keys2.bak",
            "/home/u/xauthorized_keys",
            "/etc/ssh/authorized_keys/",
            "/etc/ssh/authorized_keys/a/b",
        ] {
            assert!(r.evaluate(&fim_event(FimOp::Modified, p)).is_none(), "{p}");
        }
    }

    // ── Wave 2 (TST-004): permission and ownership changes ─────────

    fn attr_event(path: &str, before: (u32, u32, u32), after: (u32, u32, u32)) -> Event {
        let mut e = fim_event(FimOp::AttrChanged, path);
        if let Event::Fim(fe) = &mut e {
            fe.attrs = Some(nn_model::telemetry::FileAttrChange {
                mode_before: before.0,
                mode_after: after.0,
                uid_before: before.1,
                uid_after: after.1,
                gid_before: before.2,
                gid_after: after.2,
            });
        }
        e
    }

    #[test]
    fn a_set_uid_bit_on_a_system_binary_is_killed_its_removal_is_not() {
        let r = NnLFim001SystemBinaryModified::new(H::inert_installer_window());
        let v = r
            .evaluate(&attr_event("/usr/sbin/sshd", (0o755, 0, 0), (0o4755, 0, 0)))
            .expect("chmod u+s on a system binary");
        assert_eq!(v.action, ResponseAction::KillProcessTree);
        assert_eq!(v.severity, Severity::Critical);
        assert!(v.reasoning.contains("set-uid added"), "{}", v.reasoning);
        // writable by others, or a new owner: the next rewrite is anyone's
        assert!(
            r.evaluate(&attr_event("/usr/bin/sudo", (0o755, 0, 0), (0o757, 0, 0)))
                .is_some()
        );
        assert!(
            r.evaluate(&attr_event(
                "/usr/bin/sudo",
                (0o755, 0, 0),
                (0o755, 1000, 0)
            ))
            .is_some()
        );
        // hardening (`chmod u-s`) and a harmless read bit: recorded only
        assert!(
            r.evaluate(&attr_event("/usr/bin/chfn", (0o4755, 0, 0), (0o755, 0, 0)))
                .is_none()
        );
        assert!(
            r.evaluate(&attr_event("/usr/bin/x", (0o711, 0, 0), (0o755, 0, 0)))
                .is_none()
        );
    }

    #[test]
    fn shadow_made_readable_by_others_is_a_sensitive_change() {
        let r = NnLFim003SensitiveConfigModified;
        let v = r
            .evaluate(&attr_event("/etc/shadow", (0o640, 0, 42), (0o644, 0, 42)))
            .expect("chmod o+r /etc/shadow");
        assert_eq!(v.severity, Severity::High);
        // a fixed message: the reasoning names the modifier's uid (CodeQL
        // rust/cleartext-logging)
        assert!(
            v.reasoning.contains("readable by group/others"),
            "the reasoning says the file became readable by group/others"
        );
        // closing it again is not
        assert!(
            r.evaluate(&attr_event("/etc/shadow", (0o644, 0, 42), (0o640, 0, 42)))
                .is_none()
        );
    }

    #[test]
    fn an_authorized_keys_file_handed_to_another_owner_fires() {
        let r = NnLFim004AuthorizedKeysModified;
        assert!(
            r.evaluate(&attr_event(
                "/root/.ssh/authorized_keys",
                (0o600, 0, 0),
                (0o600, 1000, 1000)
            ))
            .is_some()
        );
        assert!(
            r.evaluate(&attr_event(
                "/root/.ssh/authorized_keys",
                (0o644, 0, 0),
                (0o600, 0, 0)
            ))
            .is_none()
        );
    }

    #[test]
    fn a_chmod_of_a_bait_is_a_touch() {
        let r = NnLFim024AntiTamperHoneypotModified::new(1);
        let bait = HONEYPOT_PATHS[0];
        assert!(
            r.evaluate(&attr_event(bait, (0o644, 0, 0), (0o600, 0, 0)))
                .is_some()
        );
    }

    // ── NN-L-FIM-005 ────────────────────────────────────────────

    // The host's syslog uid for carve-out tests (matches the
    // `syslog:x:103:104:` row this code targets); the rule is built
    // with it so condition (b) can be satisfied or deliberately missed.
    const TEST_SYSLOG_UID: u32 = 103;
    const RSYSLOGD_EXE: &str = "/usr/sbin/rsyslogd";

    #[test]
    fn fim005_fires_on_log_modification_but_logs_only() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        for path in &[
            "/var/log/auth.log",
            "/var/log/syslog",
            "/var/audit/audit.log",
        ] {
            // `fim_event` leaves modifier_exe + sizes None, so the
            // rsyslogd-append carve-out can't apply — the rule fires.
            let v = r
                .evaluate(&fim_event(FimOp::Modified, path))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.severity, Severity::High);
            // KEY: action is Log, NOT Kill. Killing logrotate
            // is the wrong response.
            assert_eq!(v.action, ResponseAction::Log);
        }
    }

    #[test]
    fn fim005_does_not_fire_on_non_log_paths() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        assert!(
            r.evaluate(&fim_event(FimOp::Modified, "/etc/passwd"))
                .is_none()
        );
        assert!(r.evaluate(&fim_event(FimOp::Modified, "/tmp/x")).is_none());
    }

    // ── NN-L-FIM-005 FP-1 — rsyslogd-append carve-out ────────────
    //
    // Suppress ONLY when (a) writer exe is rsyslogd ∧ (b) uid is
    // syslog ∧ (c) the file grew (append). Any single condition
    // missing — or a truncation — still fires (action: Log).

    /// (a) ∧ (b) ∧ (c) all hold → rsyslogd's own append is suppressed.
    #[test]
    fn fim005_rsyslogd_append_is_exempt() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        for path in &["/var/log/syslog", "/var/log/kern.log", "/var/log/auth.log"] {
            // file grew 4096 -> 8192 (append).
            let ev = fim_log_modify(
                path,
                Some(RSYSLOGD_EXE),
                TEST_SYSLOG_UID,
                Some(8192),
                Some(4096),
            );
            assert!(
                r.evaluate(&ev).is_none(),
                "rsyslogd append on {path} must NOT fire"
            );
        }
        // The `/sbin/rsyslogd` merged-/usr alias is exempt too.
        let ev = fim_log_modify(
            "/var/log/syslog",
            Some("/sbin/rsyslogd"),
            TEST_SYSLOG_UID,
            Some(200),
            Some(100),
        );
        assert!(
            r.evaluate(&ev).is_none(),
            "/sbin/rsyslogd alias must be exempt"
        );
    }

    /// (c) fails — rsyslogd-as-syslog but the file SHRANK → a
    /// truncation, the exact tamper signal the rule exists for. Fires.
    #[test]
    fn fim005_rsyslogd_truncation_still_fires() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        // 8192 -> 0: log wiped.
        let ev = fim_log_modify(
            "/var/log/syslog",
            Some(RSYSLOGD_EXE),
            TEST_SYSLOG_UID,
            Some(0),
            Some(8192),
        );
        let v = r.evaluate(&ev).expect("rsyslogd truncation must fire");
        assert_eq!(v.action, ResponseAction::Log);
        assert_eq!(v.severity, Severity::High);
    }

    /// Lot 344 (named, the alpha's false positives): `logrotate`'s
    /// `copytruncate` truncates the log in place; `rsyslogd`'s appends since
    /// the last record are emitted at the close of logrotate's file, and the
    /// drain reads the file after the truncation — smaller than before. The
    /// kernel's record says every write was an `O_APPEND` write by rsyslogd
    /// alone, and that ANOTHER process truncated the file while they were
    /// pending — the truncation's own record (logrotate's) read first (the
    /// review of #554, F1: the input now says it; the appends alone proved
    /// nothing). Not a truncation by rsyslogd. Another program, or the
    /// record without the kernel's append proof, still fires.
    #[test]
    fn fim005_rsyslogd_appends_read_after_another_s_truncation_are_exempt() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        let shrunk = |exe: Option<&str>, uid: u32, appends_only: bool| {
            let Event::Fim(mut fe) =
                fim_log_modify("/var/log/syslog", exe, uid, Some(310), Some(81_920))
            else {
                unreachable!()
            };
            fe.appends_only = appends_only;
            fe.truncated_by_another = true;
            Event::Fim(fe)
        };
        assert!(
            r.evaluate(&shrunk(Some(RSYSLOGD_EXE), TEST_SYSLOG_UID, true))
                .is_none(),
            "rsyslogd's O_APPEND writes read after another's truncation"
        );
        // the same shrink without the kernel's record: a truncation
        assert!(
            r.evaluate(&shrunk(Some(RSYSLOGD_EXE), TEST_SYSLOG_UID, false))
                .is_some()
        );
        // the flag proves an append, not who wrote: another program fires
        assert!(
            r.evaluate(&shrunk(Some("/usr/bin/tee"), TEST_SYSLOG_UID, true))
                .is_some()
        );
        assert!(r.evaluate(&shrunk(None, TEST_SYSLOG_UID, true)).is_some());
        // Debian's packaged rsyslogd runs as root: the kernel's proof is
        // enough; without it, root's rsyslogd is judged as before
        assert!(r.evaluate(&shrunk(Some(RSYSLOGD_EXE), 0, true)).is_none());
        assert!(r.evaluate(&shrunk(Some(RSYSLOGD_EXE), 0, false)).is_some());
        let none = NnLFim005LogTruncated::new(None);
        assert!(
            none.evaluate(&shrunk(Some(RSYSLOGD_EXE), 0, true))
                .is_none()
        );
        assert!(
            none.evaluate(&shrunk(Some(RSYSLOGD_EXE), 0, false))
                .is_some()
        );
    }

    /// Lot 350 (named, F2-1): rsyslogd's appends emitted by the drain's own
    /// re-hash were already in the bytes the previous record was judged on
    /// (`unchanged_since_read`: the same size and SHA-256) — exempt, for
    /// root's rsyslogd and the `syslog` user's, only with the kernel's record
    /// of `O_APPEND` writes by the daemon alone. Without that record, from
    /// another writer, or with sizes that are not the same: High.
    #[test]
    fn fim005_rsyslogd_appends_already_read_are_exempt_and_nothing_else() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        let ev = |exe: &str, uid: u32, new: u64, base: u64, appends: bool, read: bool| {
            let Event::Fim(mut fe) =
                fim_log_modify("/var/log/syslog", Some(exe), uid, Some(new), Some(base))
            else {
                unreachable!()
            };
            fe.appends_only = appends;
            fe.unchanged_since_read = read;
            Event::Fim(fe)
        };
        for uid in [0, TEST_SYSLOG_UID] {
            assert!(
                r.evaluate(&ev(RSYSLOGD_EXE, uid, 8_292, 8_292, true, true))
                    .is_none()
            );
            for (exe, new, appends, read) in [
                (RSYSLOGD_EXE, 8_292, true, false),
                (RSYSLOGD_EXE, 8_292, false, true),
                ("/usr/bin/python3.12", 8_292, true, true),
                (RSYSLOGD_EXE, 4_196, true, true),
            ] {
                let v = r
                    .evaluate(&ev(exe, uid, new, 8_292, appends, read))
                    .unwrap_or_else(|| panic!("{exe} {new} {appends} {read}"));
                assert_eq!(v.severity, Severity::High);
            }
        }
    }

    /// The audit daemon's appends to its own log (EL9's auditd: `O_APPEND`,
    /// as root), read at the agent's start or grown since: exempt as
    /// rsyslogd's are. Its write to another log, a write without the kernel's
    /// append record, a shrink, or another writer of its log: High.
    #[test]
    fn fim005_auditd_appends_to_its_own_log_are_exempt_and_nothing_else() {
        const LOG: &str = "/var/log/audit/audit.log";
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        let ev = |path: &str, exe: &str, new: u64, appends: bool| {
            let Event::Fim(mut fe) = fim_log_modify(path, Some(exe), 0, Some(new), Some(8_292))
            else {
                unreachable!()
            };
            fe.appends_only = appends;
            fe.unchanged_since_read = true;
            Event::Fim(fe)
        };
        for (exe, new) in [("/usr/sbin/auditd", 8_292), ("/sbin/auditd", 9_000)] {
            assert!(r.evaluate(&ev(LOG, exe, new, true)).is_none(), "{exe}");
        }
        for (path, exe, new, appends) in [
            ("/var/log/messages", "/usr/sbin/auditd", 9_000, true),
            (LOG, "/usr/sbin/auditd", 9_000, false),
            (LOG, "/usr/sbin/auditd", 4_196, true),
            (LOG, "/usr/bin/tee", 9_000, true),
        ] {
            let v = r
                .evaluate(&ev(path, exe, new, appends))
                .unwrap_or_else(|| panic!("{path} {exe} {new} {appends}"));
            assert_eq!(v.severity, Severity::High);
        }
    }

    /// The review of #554 (named, F1): an `O_APPEND` write is no proof that
    /// nothing shrank — `fallocate(FALLOC_FL_COLLAPSE_RANGE)` on an
    /// `O_APPEND` file removes a range through the same write check, with
    /// no setattr. A log read smaller whose record says only "rsyslogd's
    /// `O_APPEND` writes" (no other process's truncation seen) is judged as
    /// on `main`: High, for root's rsyslogd and for the `syslog` user's. A
    /// growth by rsyslogd's appends stays exempt (Debian's root rsyslogd).
    #[test]
    fn fim005_an_append_only_shrink_no_other_truncation_explains_still_fires() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        let ev = |uid: u32, new: u64, base: u64, truncated_by_another: bool| {
            let Event::Fim(mut fe) = fim_log_modify(
                "/var/log/auth.log",
                Some(RSYSLOGD_EXE),
                uid,
                Some(new),
                Some(base),
            ) else {
                unreachable!()
            };
            fe.appends_only = true;
            fe.truncated_by_another = truncated_by_another;
            Event::Fim(fe)
        };
        for uid in [0, TEST_SYSLOG_UID] {
            let v = r
                .evaluate(&ev(uid, 4_196, 8_292, false))
                .expect("a collapsed log no truncation explains");
            assert_eq!(v.severity, Severity::High);
            // the same size, nothing grew: not an append either
            assert!(r.evaluate(&ev(uid, 8_292, 8_292, false)).is_some());
            // explained by another's truncation, or grown: exempt
            assert!(r.evaluate(&ev(uid, 4_196, 8_292, true)).is_none());
            assert!(r.evaluate(&ev(uid, 8_400, 8_292, false)).is_none());
        }
        // unknown sizes and no truncation seen: judged as before
        let Event::Fim(mut fe) =
            fim_log_modify("/var/log/auth.log", Some(RSYSLOGD_EXE), 0, None, None)
        else {
            unreachable!()
        };
        fe.appends_only = true;
        assert!(r.evaluate(&Event::Fim(fe)).is_some());
    }

    /// (a) fails — a non-rsyslogd writer growing a log path (e.g. an
    /// attacker appending) is NOT exempt. Fires.
    #[test]
    fn fim005_non_rsyslogd_writer_still_fires() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        // exe is some other binary, even at the syslog uid and growing.
        let ev = fim_log_modify(
            "/var/log/syslog",
            Some("/usr/bin/tee"),
            TEST_SYSLOG_UID,
            Some(9000),
            Some(4096),
        );
        assert!(r.evaluate(&ev).is_some(), "non-rsyslogd writer must fire");
        // And an entirely unknown exe (writer already exited) fires too.
        let ev_none = fim_log_modify(
            "/var/log/syslog",
            None,
            TEST_SYSLOG_UID,
            Some(9000),
            Some(4096),
        );
        assert!(r.evaluate(&ev_none).is_some(), "unknown exe must fire");
    }

    /// (b) fails — the rsyslogd binary running as the WRONG uid (not
    /// the syslog user) is not the trusted daemon path. Fires.
    #[test]
    fn fim005_rsyslogd_exe_wrong_uid_still_fires() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        let ev = fim_log_modify(
            "/var/log/syslog",
            Some(RSYSLOGD_EXE),
            0,
            Some(8192),
            Some(4096),
        );
        assert!(
            r.evaluate(&ev).is_some(),
            "rsyslogd exe as root (uid 0) must still fire"
        );
    }

    /// No syslog user resolved on the host (carve-out disabled): even a
    /// textbook rsyslogd append fires — fail toward alerting.
    #[test]
    fn fim005_no_syslog_uid_disables_carveout() {
        let r = NnLFim005LogTruncated::new(None);
        let ev = fim_log_modify(
            "/var/log/syslog",
            Some(RSYSLOGD_EXE),
            TEST_SYSLOG_UID,
            Some(8192),
            Some(4096),
        );
        assert!(
            r.evaluate(&ev).is_some(),
            "with no resolved syslog uid the carve-out must not apply"
        );
    }

    /// Unknown sizes (e.g. baseline missing) fail condition (c): we
    /// can't prove it's an append, so the rule fires rather than risk
    /// silencing a truncation behind a None size.
    #[test]
    fn fim005_unknown_size_fails_append_check() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        let ev = fim_log_modify(
            "/var/log/syslog",
            Some(RSYSLOGD_EXE),
            TEST_SYSLOG_UID,
            None,
            None,
        );
        assert!(r.evaluate(&ev).is_some(), "unknown sizes must fire");
        // equal sizes are not a "grew" → also fire.
        let ev_eq = fim_log_modify(
            "/var/log/syslog",
            Some(RSYSLOGD_EXE),
            TEST_SYSLOG_UID,
            Some(4096),
            Some(4096),
        );
        assert!(
            r.evaluate(&ev_eq).is_some(),
            "equal sizes are not an append"
        );
    }

    // ── NN-L-FIM-005 FP-6 — login-record logs deferred to -018/-019 ──
    //
    // wtmp/lastlog/btmp live in this rule's /var/log scope but are owned
    // by the login-aware rules NN-L-FIM-018/019, which fire only on a
    // NON-login writer. A normal login rewrites them every session — not
    // a truncation. FIM-005 must defer those three exact paths for ANY
    // writer; a real wipe is still caught by -018/-019.

    /// FIM-005 does NOT fire on the binary login-record logs, whatever
    /// the writer — attacker comm, the login machinery, even a shrink
    /// (the truncation shape it otherwise fires on). All deferred.
    #[test]
    fn fim005_defers_login_record_logs_to_018_019() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        for path in &["/var/log/wtmp", "/var/log/lastlog", "/var/log/btmp"] {
            // bare attacker-comm Modified event.
            assert!(
                r.evaluate(&fim_event(FimOp::Modified, path)).is_none(),
                "{path}: must defer to -018/-019 (attacker writer)"
            );
            // the login machinery itself.
            assert!(
                r.evaluate(&fim_event_with_comm(FimOp::Modified, path, "login"))
                    .is_none(),
                "{path}: must defer to -018/-019 (login writer)"
            );
            // a shrink: without the carve-out this is the textbook
            // truncation FIM-005 fires on — still deferred.
            let shrank = fim_log_modify(path, Some("/usr/bin/tee"), 0, Some(0), Some(8192));
            assert!(
                r.evaluate(&shrank).is_none(),
                "{path}: must defer to -018/-019 even on a shrink"
            );
        }
    }

    /// FP-6 regression: the deferral is EXACT-path. An ordinary log root
    /// still fires, and a path that merely shares a prefix with a login
    /// record (a rotated `wtmp.1`, a `lastlog.bak`) is NOT a login record
    /// — it stays in FIM-005's scope and still fires.
    #[test]
    fn fim005_still_fires_on_non_login_record_log_roots() {
        let r = NnLFim005LogTruncated::new(Some(TEST_SYSLOG_UID));
        for path in &[
            "/var/log/auth.log",    // ordinary log root — unaffected
            "/var/log/wtmp.1",      // rotated wtmp — not the exact record
            "/var/log/lastlog.bak", // backup — not the exact record
            "/var/log/btmpx",       // prefix-shares with btmp, distinct file
        ] {
            let v = r
                .evaluate(&fim_event(FimOp::Modified, path))
                .unwrap_or_else(|| panic!("FIM-005 must still fire on {path}"));
            assert_eq!(v.severity, Severity::High);
            assert_eq!(v.action, ResponseAction::Log);
        }
    }

    /// The /etc/passwd parser behind the syslog-uid resolution.
    /// Lot 311 (F4): an account whose GECOS is not UTF-8 does not hide the
    /// `syslog` user (on main the file read as nothing: the carve-out off).
    #[test]
    fn a_latin1_account_does_not_hide_the_syslog_user() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("passwd");
        std::fs::write(
            &p,
            b"u:x:1000:1000:J\xe9r\xf4me:/home/u:/bin/bash\nsyslog:x:104:110::/var/log:/usr/sbin/nologin\n",
        )
        .unwrap();
        assert_eq!(resolve_uid_by_name_in(&p, "syslog"), Some(104));
    }

    #[test]
    fn parse_passwd_uid_extracts_uid_field() {
        let body = "root:x:0:0:root:/root:/bin/bash\n\
                    # a comment line\n\
                    syslog:x:103:104::/nonexistent:/usr/sbin/nologin\n\
                    nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
        assert_eq!(parse_passwd_uid(body, "syslog"), Some(103));
        assert_eq!(parse_passwd_uid(body, "root"), Some(0));
        assert_eq!(parse_passwd_uid(body, "absent"), None);
    }

    // ── NN-L-FIM-006 ────────────────────────────────────────────

    #[test]
    fn fim006_fires_on_operator_binary_modified() {
        let r = NnLFim006OperatorBinaryModified;
        for path in &["/usr/local/bin/yum", "/usr/local/sbin/x", "/opt/app/bin/x"] {
            let v = r
                .evaluate(&fim_event(FimOp::Modified, path))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.severity, Severity::Medium);
        }
    }

    // ── NN-L-FIM-007 ────────────────────────────────────────────

    #[test]
    fn fim007_fires_on_cron_dropin_created_or_modified() {
        let r = NnLFim007CronDropInCreated::with_fresh_window();
        for (op, path) in &[
            (FimOp::Created, "/etc/cron.d/x"),
            (FimOp::Created, "/etc/cron.daily/y"),
            (FimOp::Modified, "/etc/cron.hourly/z"),
            (FimOp::Created, "/var/spool/cron/root"),
            (FimOp::Modified, "/etc/crontab"),
        ] {
            let v = r
                .evaluate(&fim_event(*op, path))
                .unwrap_or_else(|| panic!("expected fire on ({op:?}, {path})"));
            assert_eq!(v.severity, Severity::High);
        }
    }

    #[test]
    fn fim007_does_not_fire_on_unrelated_paths() {
        let r = NnLFim007CronDropInCreated::with_fresh_window();
        assert!(
            r.evaluate(&fim_event(FimOp::Created, "/etc/passwd"))
                .is_none()
        );
        assert!(
            r.evaluate(&fim_event(FimOp::Created, "/var/spool/lpd/x"))
                .is_none()
        );
    }

    /// FP-3 dedup helper: a cron-path event with a caller-chosen
    /// modifier pid + timestamp so the `(pid, path, ts)` window
    /// behaviour is exercisable (the default `fim_event` pins both).
    fn cron_event(op: FimOp, path: &str, pid: u32, ts_ns: u64) -> Event {
        Event::Fim(FimEvent {
            timestamp_ns: ts_ns,
            path: path.to_string(),
            op,
            new_sha256: Some([0xAA; 32]),
            baseline_sha256: Some([0xBB; 32]),
            new_size: None,
            baseline_size: None,
            modifier_exe: None,
            modifier_pid: pid,
            modifier_uid: 0,
            modifier_comm: "crontab".to_string(),
            dest_path: None,
            child_truncated: false,
            wide_coverage: false,
            owner_uid: None,
            reader_dac_capable: false,
            capability: None,
            attrs: None,
            file_key: None,
            is_dir: false,
            moved_in: false,
            appends_only: false,
            one_writer: false,
            truncated_by_another: false,
            unchanged_since_read: false,
            renamed_away: false,
            modifier_start: 0,
        })
    }

    /// A cron event as the drain reports it: the file it is about
    /// (NN-AUD-285: `file`, an inode; `None` when the drain could not tell
    /// it), whether the child was moved in, and whether the event is the
    /// watched directory's own.
    fn cron_file_event(
        op: FimOp,
        path: &str,
        pid: u32,
        ts_ns: u64,
        file: Option<u64>,
        moved_in: bool,
        is_dir: bool,
    ) -> Event {
        let Event::Fim(mut fe) = cron_event(op, path, pid, ts_ns) else {
            unreachable!()
        };
        fe.file_key = file.map(|ino| InodeKey { dev: 8, ino });
        fe.moved_in = moved_in;
        fe.is_dir = is_dir;
        Event::Fim(fe)
    }

    /// FP-4: a single `crontab -e` install is atomic but fans out into
    /// several FIM ops across THREE distinct paths within milliseconds —
    /// the temp file, the renamed-into-place crontab, and the spool
    /// directory itself — and must yield exactly ONE verdict. NN-AUD-285:
    /// the temp file and the crontab are one inode (a rename keeps it), the
    /// directory's own events are the directory's. The hooks fire before
    /// the operation, so the drain may not see the temporary file yet, or
    /// see it no more, or look at the final name before the rename lands:
    /// each of those orders is still one verdict.
    #[test]
    fn fim007_dedups_single_edit_burst_into_one_verdict() {
        const T: u64 = 0x7e; // the temporary file's inode, renamed into place
        const D: u64 = 0xd1; // the spool directory
        const OLD: u64 = 0x01d; // the crontab it replaces
        let pid = 909;
        let base = 1_700_000_000_000_000_000u64;
        let tmp = "/var/spool/cron/crontabs/tmp.AbC123";
        let final_ = "/var/spool/cron/crontabs/root";
        let dir = "/var/spool/cron/crontabs";
        type Op = (FimOp, &'static str, u64, Option<u64>, bool, bool);
        let orders: &[(&str, &[Op])] = &[
            (
                "every file read in time",
                &[
                    (FimOp::Created, tmp, 0, Some(T), false, false), // mkstemp
                    (FimOp::Modified, tmp, 1, Some(T), false, false), // content
                    (FimOp::Created, final_, 5, Some(T), true, false), // rename
                    (FimOp::Modified, dir, 5, Some(D), false, true), // dir entry
                    (FimOp::Modified, final_, 8, Some(T), false, false), // setattr
                    (FimOp::Modified, dir, 10, Some(D), false, true), // dir setattr
                ],
            ),
            (
                "temporary file not created yet when read",
                &[
                    (FimOp::Created, tmp, 0, None, false, false),
                    (FimOp::Modified, tmp, 1, Some(T), false, false),
                    (FimOp::Created, final_, 5, Some(T), true, false),
                    (FimOp::Modified, dir, 10, Some(D), false, true),
                ],
            ),
            (
                "temporary file already renamed when read",
                &[
                    (FimOp::Created, tmp, 0, None, false, false),
                    (FimOp::Created, final_, 5, Some(T), true, false),
                    (FimOp::Modified, final_, 6, Some(T), false, false), // replacement
                    (FimOp::Modified, dir, 10, Some(D), false, true),
                ],
            ),
            (
                "final name read before the rename landed",
                &[
                    (FimOp::Created, tmp, 0, Some(T), false, false),
                    (FimOp::Created, final_, 5, None, true, false),
                    (FimOp::Modified, final_, 7, Some(T), false, false), // replacement
                    (FimOp::Modified, dir, 10, Some(D), false, true),
                ],
            ),
            (
                "an in-place edit of an existing crontab",
                &[
                    (FimOp::Modified, final_, 0, Some(OLD), false, false),
                    (FimOp::Modified, final_, 3, Some(OLD), false, false),
                    (FimOp::Modified, dir, 4, Some(D), false, true),
                ],
            ),
        ];
        for (order, burst) in orders {
            let r = NnLFim007CronDropInCreated::with_fresh_window();
            let fired = burst
                .iter()
                .filter(|(op, path, ms, file, moved_in, is_dir)| {
                    r.evaluate(&cron_file_event(
                        *op,
                        path,
                        pid,
                        base + ms * 1_000_000,
                        *file,
                        *moved_in,
                        *is_dir,
                    ))
                    .is_some()
                })
                .count();
            assert_eq!(fired, 1, "{order}: one logical edit, ONE verdict");
        }
    }

    /// External audit NN-AUD-285 (FIMR-011): two drop-ins written by one
    /// process within the window are two files, two verdicts — with their
    /// content writes, and whether or not the drain read each file when it
    /// was created. On `main` the second was coalesced into the first.
    #[test]
    fn fim007_two_distinct_dropins_fire_twice() {
        let base = 1_700_000_000_000_000_000u64;
        let a = "/etc/cron.d/job-a";
        let b = "/etc/cron.d/job-b";
        type Op = (FimOp, &'static str, u64, Option<u64>);
        let orders: &[&[Op]] = &[
            &[
                (FimOp::Created, a, 0, Some(0xa)),
                (FimOp::Modified, a, 1, Some(0xa)),
                (FimOp::Created, b, 2, Some(0xb)),
                (FimOp::Modified, b, 3, Some(0xb)),
            ],
            &[
                (FimOp::Created, a, 0, None),
                (FimOp::Created, b, 1, None),
                (FimOp::Modified, a, 2, Some(0xa)),
                (FimOp::Modified, b, 3, Some(0xb)),
            ],
            &[
                (FimOp::Created, a, 0, None),
                (FimOp::Created, b, 1, Some(0xb)),
            ],
        ];
        for burst in orders {
            let r = NnLFim007CronDropInCreated::with_fresh_window();
            let fired: Vec<String> = burst
                .iter()
                .filter_map(|(op, path, ms, file)| {
                    r.evaluate(&cron_file_event(
                        *op,
                        path,
                        5,
                        base + ms * 1_000_000,
                        *file,
                        false,
                        false,
                    ))
                })
                .map(|v| v.event_filename)
                .collect();
            assert_eq!(fired, [a, b], "{burst:?}");
        }
    }

    /// NN-AUD-285: names do not matter — two drop-ins named like a
    /// temporary file (`tmp.*`) are still two files, and fire twice.
    #[test]
    fn fim007_tmp_named_dropins_fire_twice() {
        let base = 1_700_000_000_000_000_000u64;
        let r = NnLFim007CronDropInCreated::with_fresh_window();
        let fired = [("/etc/cron.d/tmp.1", 0x11), ("/etc/cron.d/tmp.2", 0x12)]
            .iter()
            .enumerate()
            .filter(|(i, (path, ino))| {
                r.evaluate(&cron_file_event(
                    FimOp::Created,
                    path,
                    5,
                    base + *i as u64 * 1_000_000,
                    Some(*ino),
                    false,
                    false,
                ))
                .is_some()
            })
            .count();
        assert_eq!(fired, 2);
    }

    /// NN-AUD-288 (FIMR-014): a directory entry covers what lies below it,
    /// the `/etc/crontab` file entry only itself.
    #[test]
    fn cron_bucket_separates_file_and_dir_entries() {
        assert_eq!(cron_dedup_bucket("/etc/crontab.bak"), None);
        assert_eq!(cron_dedup_bucket("/etc/crontabs/x"), None);
        assert_eq!(cron_dedup_bucket("/etc/crontab"), Some("/etc/crontab"));
        assert_eq!(cron_dedup_bucket("/etc/cron.d/job"), Some("/etc/cron.d"));
        assert_eq!(
            cron_dedup_bucket("/var/spool/cron/crontabs/root"),
            Some("/var/spool/cron")
        );
        let r = NnLFim007CronDropInCreated::with_fresh_window();
        assert!(
            r.evaluate(&fim_event(FimOp::Created, "/etc/crontab.bak"))
                .is_none()
        );
        assert!(
            r.evaluate(&fim_event(FimOp::Modified, "/etc/crontab"))
                .is_some()
        );
    }

    /// Genuinely distinct persistence events are never swallowed: a
    /// second drop-in (NN-AUD-285), a DIFFERENT cron directory, a DIFFERENT
    /// pid, and a re-edit of the same file AFTER the window all still fire;
    /// a repeat on the same file inside the window does not.
    #[test]
    fn fim007_distinct_dirs_pids_and_post_window_edits_still_fire() {
        let r = NnLFim007CronDropInCreated::with_fresh_window();
        let base = 1_700_000_000_000_000_000u64;
        // First drop-in into /etc/cron.d → fires.
        assert!(
            r.evaluate(&cron_event(FimOp::Created, "/etc/cron.d/job-a", 5, base))
                .is_some(),
            "first distinct drop-in must fire"
        );
        // NN-AUD-285: a SECOND file in the SAME cron dir by the SAME pid
        // within the window is a second drop-in, not part of the first
        // edit (the drain could tell neither file here) → fires.
        assert!(
            r.evaluate(&cron_event(
                FimOp::Created,
                "/etc/cron.d/job-b",
                5,
                base + 5_000_000
            ))
            .is_some(),
            "a second drop-in in the same cron dir + pid + window must fire"
        );
        // A DISTINCT cron directory (same pid + instant) → distinct key → fires.
        assert!(
            r.evaluate(&cron_event(
                FimOp::Created,
                "/etc/cron.daily/job-c",
                5,
                base
            ))
            .is_some(),
            "a distinct cron directory must still fire"
        );
        // Same cron dir, DIFFERENT pid → distinct key → fires.
        assert!(
            r.evaluate(&cron_event(FimOp::Created, "/etc/cron.d/job-d", 6, base))
                .is_some(),
            "the same cron dir touched by a different pid is a distinct event — must fire"
        );
        // A repeat on the same file by pid 5 still inside the window → suppressed.
        assert!(
            r.evaluate(&cron_event(
                FimOp::Modified,
                "/etc/cron.d/job-a",
                5,
                base + 100_000_000 // +100 ms
            ))
            .is_none(),
            "a repeat on the same file by the same pid inside the window must be suppressed"
        );
        // …and after the 2 s window lapses → fires again (a real 2nd edit).
        assert!(
            r.evaluate(&cron_event(
                FimOp::Modified,
                "/etc/cron.d/job-a",
                5,
                base + CRON_DEDUP_WINDOW_NS
            ))
            .is_some(),
            "a genuinely separate edit after the window must fire again"
        );
    }

    // ── NN-L-FIM-008 ────────────────────────────────────────────

    #[test]
    fn fim008_fires_on_kmod_modified() {
        let r = NnLFim008KernelModuleModified;
        let v = r
            .evaluate(&fim_event(
                FimOp::Modified,
                "/lib/modules/6.8.0-117-generic/kernel/fs/ext4/ext4.ko",
            ))
            .expect("kmod modification must fire");
        assert_eq!(v.severity, Severity::Critical);
        assert_eq!(v.action, ResponseAction::KillProcessTree);
    }

    // ── NN-L-FIM-009 ────────────────────────────────────────────

    #[test]
    fn fim009_fires_on_systemd_unit_dropped_or_modified() {
        let r = NnLFim009SystemdUnitDropped::new(H::inert_installer_window());
        for (op, path) in &[
            (FimOp::Created, "/etc/systemd/system/evil.service"),
            (FimOp::Modified, "/lib/systemd/system/sshd.service"),
            (FimOp::Created, "/usr/lib/systemd/system/x.service"),
        ] {
            let v = r
                .evaluate(&fim_event(*op, path))
                .unwrap_or_else(|| panic!("expected fire on ({op:?}, {path})"));
            assert_eq!(v.severity, Severity::High);
        }
    }

    #[test]
    fn fim009_does_not_fire_on_systemd_socket_or_runtime() {
        let r = NnLFim009SystemdUnitDropped::new(H::inert_installer_window());
        // /run/systemd/system/ is runtime state, not a unit file
        // root. systemctl writes runtime overrides there; not
        // a persistence vector.
        assert!(
            r.evaluate(&fim_event(FimOp::Created, "/run/systemd/system/x.service"))
                .is_none()
        );
    }

    // ── NN-L-FIM-009 — FIM-009 self-upgrade downgrade (§15.1) ────

    /// An open window, which is exactly what the rule reads. R08b (lab PR
    /// 251): the test host's window is a `bool`; the agent's override,
    /// armed with a future deadline, opens the same way through its host.
    fn armed_override() -> Arc<crate::posture::host::testing::TestWindow> {
        Arc::new(true.into())
    }

    /// Inside an OPEN window, a write to the agent's OWN unit is
    /// downgraded from KillProcess/High to an audit Log/Low.
    #[test]
    fn fim009_downgrades_own_unit_under_open_window() {
        let r = NnLFim009SystemdUnitDropped::new(armed_override());
        let v = r
            .evaluate(&fim_event(
                FimOp::Modified,
                "/etc/systemd/system/northnarrow-agent.service",
            ))
            .expect("own-unit write still produces a verdict");
        assert_eq!(
            v.action,
            ResponseAction::Log,
            "downgraded to audit, not silenced"
        );
        assert_eq!(v.severity, Severity::Low);
        // The write is still attributed (pid carried for the audit row).
        assert_eq!(v.event_pid, 42);
    }

    /// With NO open window (disarmed override), the agent's own unit
    /// trips the kill exactly as before — the default detect posture.
    #[test]
    fn fim009_kills_own_unit_when_window_closed() {
        let r = NnLFim009SystemdUnitDropped::new(H::inert_installer_window());
        let v = r
            .evaluate(&fim_event(
                FimOp::Modified,
                "/etc/systemd/system/northnarrow-agent.service",
            ))
            .unwrap();
        assert_eq!(v.action, ResponseAction::KillProcess);
        assert_eq!(v.severity, Severity::High);
    }

    /// Tight scope: a FOREIGN unit still trips KillProcess even while a
    /// window is open — the downgrade is ONLY for the agent's own units.
    #[test]
    fn fim009_kills_foreign_unit_even_under_open_window() {
        let r = NnLFim009SystemdUnitDropped::new(armed_override());
        let v = r
            .evaluate(&fim_event(
                FimOp::Created,
                "/etc/systemd/system/evil.service",
            ))
            .unwrap();
        assert_eq!(v.action, ResponseAction::KillProcess);
        assert_eq!(v.severity, Severity::High);
    }

    /// Lot 273d (round 17's C111: the lab case's shell was killed for the
    /// drop-in it wrote inside a window): a drop-in of our units written
    /// inside an OPEN window is the operator's configuration — a Log/Low;
    /// outside one, or another unit's drop-in, or a path that only looks
    /// like ours, still trips the kill.
    #[test]
    fn fim009_lets_a_drop_in_of_our_units_be_written_inside_a_window() {
        let open = NnLFim009SystemdUnitDropped::new(armed_override());
        let closed = NnLFim009SystemdUnitDropped::new(H::inert_installer_window());
        for p in [
            "/etc/systemd/system/northnarrow-agent.service.d/62-x.conf",
            "/etc/systemd/system/northnarrow-watchdog.service.d/override.conf",
            "/etc/systemd/system/northnarrow-.service.d/10-a.conf",
            "/etc/systemd/system/northnarrow.slice.d/50-MemoryMax.conf",
            "/usr/lib/systemd/system/northnarrow-agent.service.d/x.conf",
        ] {
            let v = open.evaluate(&fim_event(FimOp::Created, p)).unwrap();
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::Log, Severity::Low),
                "{p}"
            );
            let v = closed.evaluate(&fim_event(FimOp::Created, p)).unwrap();
            assert_eq!(v.action, ResponseAction::KillProcess, "{p}: no window");
        }
        for p in [
            "/etc/systemd/system/evil.service.d/override.conf",
            "/etc/systemd/system/northnarrow-agent.service.d/../evil.service",
            "/etc/systemd/system/northnarrow-agent.service.d/sub/x.conf",
            "/etc/systemd/system/northnarrow-agent.service.d/x.service",
            "/etc/systemd/system/northnarrow-agent.service.d/.conf",
            "/etc/systemd/system/northnarrow-agent.service.dx/x.conf",
        ] {
            let v = open.evaluate(&fim_event(FimOp::Created, p)).unwrap();
            assert_eq!(v.action, ResponseAction::KillProcess, "{p}");
        }
    }

    // ── builder hygiene ─────────────────────────────────────────

    #[test]
    fn fim_rules_builder_returns_distinct_rules() {
        let rules = fim_rules(H::inert_installer_window());
        // C5.1 grew the set from 9 → 10 with the
        // NN-L-FIM-010 ransomware-extension rule. Count
        // assertion lifted from a literal 9 to "matches the
        // built set" + the distinct-IDs guard.
        let n = rules.len();
        assert!(n >= 10, "expected at least 10 FIM rules, got {n}");
        let ids: std::collections::HashSet<&str> = rules.iter().map(|r| r.id()).collect();
        assert_eq!(ids.len(), n, "rule IDs must be unique");
        for id in &ids {
            assert!(
                id.starts_with("NN-L-FIM-"),
                "rule id {id} must use the NN-L-FIM- namespace"
            );
        }
    }

    /// Critical rules are NEVER throttled by §6.5 — encoded as
    /// "rule 001, 002, 008, 010 produce Severity::Critical".
    /// The C4 `DriftRateLimiter::try_consume(Critical) → Ok(())`
    /// invariant + this severity assertion together enforce the
    /// Q4 lock-in across the drain → rule boundary. C5.1 added
    /// NN-L-FIM-010 (ransomware) to the Critical roster.
    #[test]
    fn critical_rules_lock_in_severity() {
        // Smoke: each fires at Critical on its canonical input.
        let events = [
            (
                NnLFim001SystemBinaryModified::new(H::inert_installer_window())
                    .evaluate(&fim_event(FimOp::Modified, "/usr/bin/sshd")),
                Severity::Critical,
            ),
            (
                NnLFim002NewSuidBinary.evaluate(&fim_event(FimOp::Linked, "/tmp/.x")),
                Severity::Critical,
            ),
            (
                NnLFim008KernelModuleModified.evaluate(&fim_event(
                    FimOp::Modified,
                    "/lib/modules/6.8.0/kernel/fs/x.ko",
                )),
                Severity::Critical,
            ),
            (
                NnLFim010RansomwareExtensionRename::default()
                    .evaluate(&fim_event(FimOp::Renamed, "/home/u/photo.jpg.locked")),
                Severity::Critical,
            ),
        ];
        for (verdict, expected_severity) in events {
            let v = verdict.expect("expected fire");
            assert_eq!(v.severity, expected_severity);
        }
    }

    // ── NN-L-FIM-010 (C5.1) ─────────────────────────────────────

    /// Lab PR 225: one verdict per rename — the watched directory's
    /// moved-in record of a rename the rule already judged as the watched
    /// file's `Renamed` gives none. Lab PR 249: the rule remembers what it
    /// judged, not the process: another rule instance (another engine — a
    /// parallel replay, another test) judges the same record afresh. The
    /// list was process-wide.
    #[test]
    fn fim010_one_verdict_per_rename_is_the_rule_s_own() {
        let new = "/srv/data/per-rule.db.locked";
        let mut renamed = fim_renamed_with_dest("/srv/data/per-rule.db", new);
        let mut created = fim_event(FimOp::Created, new);
        for e in [&mut renamed, &mut created] {
            if let Event::Fim(fe) = e {
                fe.modifier_pid = 7272;
            }
        }
        if let Event::Fim(fe) = &mut created {
            fe.moved_in = true;
        }
        let judged = NnLFim010RansomwareExtensionRename::default();
        let v = judged.evaluate(&renamed).expect("the file's rename fires");
        assert_eq!(v.action, ResponseAction::KillProcessTree);
        assert!(
            judged.evaluate(&created).is_none(),
            "the same rename's second record"
        );
        let other = NnLFim010RansomwareExtensionRename::default();
        let v = other
            .evaluate(&created)
            .expect("another rule judges the record afresh");
        assert_eq!(v.severity, Severity::Critical);
        assert_eq!(v.action, ResponseAction::Log, "the moved-in kill is held");
    }

    /// Review of lab PR 225 (decision of 21/10/2026): the moved-in match
    /// is new, so its kill is held behind the per-rule policy — a Critical
    /// record — and it does not suppress the watched file's own `Renamed`
    /// of the same rename, which kills as before.
    #[test]
    fn fim010_moved_in_is_held_and_does_not_hide_the_files_rename() {
        let r = NnLFim010RansomwareExtensionRename::default();
        let new = "/srv/data/held-review.db.locked";
        let mut created = fim_event(FimOp::Created, new);
        if let Event::Fim(fe) = &mut created {
            fe.moved_in = true;
            fe.modifier_pid = 7171;
        }
        let v = r.evaluate(&created).expect("moved-in fires");
        assert_eq!(v.severity, Severity::Critical);
        assert_eq!(v.action, ResponseAction::Log);
        assert!(v.reasoning.contains("[held back: "), "{}", v.reasoning);
        let mut renamed = fim_renamed_with_dest("/srv/data/held-review.db", new);
        if let Event::Fim(fe) = &mut renamed {
            fe.modifier_pid = 7171;
        }
        let k = r.evaluate(&renamed).expect("the file's rename still fires");
        assert_eq!(k.action, ResponseAction::KillProcessTree);
    }

    #[test]
    fn fim010_fires_on_renamed_to_ransomware_extension() {
        let r = NnLFim010RansomwareExtensionRename::default();
        for path in &[
            "/home/u/photo.jpg.locked",
            "/home/u/doc.txt.encrypted",
            "/srv/backup/db.sql.crypted",
            "/var/data/payroll.xlsx.wcry",
            "/home/u/code.py.lockbit",
            "/etc/foo.conti",
            "/tmp/.x.blackcat",
        ] {
            let v = r
                .evaluate(&fim_event(FimOp::Renamed, path))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.severity, Severity::Critical);
            assert_eq!(v.action, ResponseAction::KillProcessTree);
            assert!(v.rule_id.contains("NN-L-FIM-010"));
        }
    }

    /// External audit NN-AUD-287 (FIMR-013): the extension matches in any
    /// case, on the source and on the destination.
    #[test]
    fn fim010_matches_extension_case_insensitively() {
        let r = NnLFim010RansomwareExtensionRename::default();
        for path in [
            "/etc/foo.conf.LOCKED",
            "/etc/foo.conf.Crypted",
            "/usr/bin/sshd.LockBit",
        ] {
            let v = r
                .evaluate(&fim_event(FimOp::Renamed, path))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.action, ResponseAction::KillProcessTree);
        }
        let Event::Fim(mut fe) = fim_event(FimOp::Renamed, "/etc/hosts") else {
            unreachable!()
        };
        fe.dest_path = Some("/etc/hosts.ENCRYPTED".to_string());
        assert!(r.evaluate(&Event::Fim(fe)).is_some());
        // The negatives stay negative in any case.
        for path in ["/run/dbus.LOCK", "/etc/passwd.BAK", "/home/u/LOCKED"] {
            assert!(
                r.evaluate(&fim_event(FimOp::Renamed, path)).is_none(),
                "false positive on {path}"
            );
        }
    }

    #[test]
    fn fim010_does_not_fire_on_legitimate_lock_or_temp_extensions() {
        let r = NnLFim010RansomwareExtensionRename::default();
        // PID lock files in /var/run/, /run/, /tmp/ use .lock
        // (singular) — the rule matches .locked only. Asserted
        // false-positive guard.
        for path in &[
            "/var/run/sshd.lock",
            "/run/dbus.lock",
            "/tmp/build.lock",
            // Editor + admin convention extensions.
            "/home/u/doc.txt.tmp",
            "/etc/passwd.bak",
            "/home/u/.vimrc.swp",
            "/home/u/.vimrc.swo",
            // No ext at all — bare-named file matching one of
            // the markers as the WHOLE name must NOT fire
            // (extension is the leading-dot pattern).
            "/home/u/locked",
            "/home/u/encrypted",
            "/home/u/conti",
        ] {
            assert!(
                r.evaluate(&fim_event(FimOp::Renamed, path)).is_none(),
                "false-positive on {path}"
            );
        }
    }

    #[test]
    fn fim010_does_not_fire_on_non_rename_ops() {
        let r = NnLFim010RansomwareExtensionRename::default();
        let path = "/home/u/photo.jpg.locked";
        // Created / Modified / Deleted / Linked of a
        // ransomware-extension file are caught (or not) by
        // OTHER rules — NN-L-FIM-010 is specifically the
        // *rename to* signal that proves the encrypt loop is
        // running.
        assert!(r.evaluate(&fim_event(FimOp::Created, path)).is_none());
        assert!(r.evaluate(&fim_event(FimOp::Modified, path)).is_none());
        assert!(r.evaluate(&fim_event(FimOp::Deleted, path)).is_none());
        assert!(r.evaluate(&fim_event(FimOp::Linked, path)).is_none());
    }

    // ── Polish #3 — NN-L-FIM-010 dest-path matcher tests ────────

    /// Polish #3 test: a watched file renamed TO a ransomware
    /// extension fires the rule via the new `dest_path` matcher.
    /// This is the canonical ransomware scenario the rule was
    /// designed for: src (watched path) is `doc.docx`, dest is
    /// `doc.docx.crypted`.
    #[test]
    fn fim010_fires_on_dest_path_match_when_src_clean() {
        let r = NnLFim010RansomwareExtensionRename::default();
        let v = r
            .evaluate(&fim_renamed_with_dest(
                "/home/u/documents/quarterly.docx",
                "/home/u/documents/quarterly.docx.crypted",
            ))
            .expect("dest .crypted must fire rule");
        assert_eq!(v.severity, Severity::Critical);
        assert_eq!(v.action, ResponseAction::KillProcessTree);
        assert!(v.rule_id.contains("NN-L-FIM-010"));
    }

    /// Polish #3 test: both src and dest are LEGITIMATE (no
    /// ransomware extension on either side) — the rule must
    /// abstain. Defends the false-positive boundary.
    #[test]
    fn fim010_does_not_fire_when_neither_src_nor_dest_match() {
        let r = NnLFim010RansomwareExtensionRename::default();
        assert!(
            r.evaluate(&fim_renamed_with_dest(
                "/home/u/draft.docx",
                "/home/u/draft.final.docx"
            ))
            .is_none(),
            "legitimate doc rename must NOT fire NN-L-FIM-010"
        );
        assert!(
            r.evaluate(&fim_renamed_with_dest(
                "/var/log/auth.log",
                "/var/log/auth.log.1"
            ))
            .is_none(),
            "logrotate-style rename must NOT fire"
        );
    }

    /// Polish #3 test: dest_path None preserves the C5.1 src-side
    /// behaviour — the existing tests already cover src-side
    /// firing via the `fim_event` helper (dest_path: None). This
    /// test explicitly asserts the rule still abstains on a clean
    /// rename with dest_path None (no regression).
    #[test]
    fn fim010_does_not_fire_when_src_clean_and_dest_path_none() {
        let r = NnLFim010RansomwareExtensionRename::default();
        assert!(
            r.evaluate(&fim_event(FimOp::Renamed, "/home/u/clean.docx"))
                .is_none(),
            "clean rename with dest_path=None must NOT fire"
        );
    }

    /// Polish #3 test: src-side match still fires (NN-L-FIM-010
    /// catches the SYMMETRIC edge — a previously-encrypted file
    /// being renamed away). The C5.1 tests cover this; this test
    /// confirms polish #3's rule extension didn't drop the
    /// src-side branch.
    #[test]
    fn fim010_still_fires_on_src_match_with_dest_clean() {
        let r = NnLFim010RansomwareExtensionRename::default();
        let v = r
            .evaluate(&fim_renamed_with_dest(
                "/home/u/document.docx.locked",
                "/tmp/quarantine/document.docx.locked",
            ))
            .expect("src .locked must still fire");
        assert!(v.rule_id.contains("NN-L-FIM-010"));
    }

    #[test]
    fn fim010_extension_list_uses_leading_dot() {
        // Curated invariant: every RANSOMWARE_EXTENSIONS entry
        // starts with '.' so partial-substring matches on file
        // bodies named "locked" / "encrypted" / etc. don't
        // false-positive (asserted in
        // `fim010_does_not_fire_on_legitimate_lock_or_temp_extensions`).
        for ext in RANSOMWARE_EXTENSIONS {
            assert!(
                ext.starts_with('.'),
                "RANSOMWARE_EXTENSIONS entry {ext:?} must start with '.'"
            );
        }
    }

    // ── C5.3 — cloud credential read family helpers ─────────────

    fn fim_event_with_comm(op: FimOp, path: &str, comm: &str) -> Event {
        Event::Fim(FimEvent {
            timestamp_ns: 1_700_000_000_000_000_000,
            path: path.to_string(),
            op,
            new_sha256: Some([0xAA; 32]),
            baseline_sha256: Some([0xBB; 32]),
            new_size: None,
            baseline_size: None,
            modifier_exe: None,
            modifier_pid: 42,
            modifier_uid: 0,
            modifier_comm: comm.to_string(),
            dest_path: None,
            child_truncated: false,
            wide_coverage: false,
            owner_uid: None,
            reader_dac_capable: false,
            capability: None,
            attrs: None,
            file_key: None,
            is_dir: false,
            moved_in: false,
            appends_only: false,
            one_writer: false,
            truncated_by_another: false,
            unchanged_since_read: false,
            renamed_away: false,
            modifier_start: 0,
        })
    }

    // ── BUG-012 (v2) — is_credential_path source-of-truth guard ──

    /// The FIM drain forwards an `Opened` event to the rule engine
    /// IFF `is_credential_path` returns true. This pins that the
    /// predicate matches a representative path for every NN-L-FIM
    /// read-rule family (011..017) — so the drain never drops a read
    /// some rule needs — AND returns false for the BUG-012 boot-noise
    /// paths the report flagged (so they stay dropped). If a rule
    /// family's fragment list changes, update the sample here.
    #[test]
    fn bug012_v2_is_credential_path_matches_every_rule_family() {
        // One sample per read-rule family — all MUST forward.
        for path in &[
            "/root/.aws/credentials",                 // 011 AWS
            "/home/u/.azure/accessTokens.json",       // 012 Azure
            "/home/u/.config/gcloud/credentials.db",  // 013 GCP
            "/home/u/.docker/config.json",            // 014 Docker
            "/home/u/.mozilla/firefox/p/logins.json", // 015 browser
            "/home/u/vault.kdbx",                     // 016 password manager
            "/home/u/.gnupg/private-keys-v1.d/x.key", // 017 GPG keyring
        ] {
            assert!(
                is_credential_path(path),
                "{path}: must be forwarded — a NN-L-FIM-011..017 rule consumes it"
            );
        }
        // BUG-012 boot-noise paths — none carries a read rule, all
        // MUST be dropped at the drain (is_credential_path == false).
        for path in &[
            "/etc/nsswitch.conf",
            "/etc/pam.d/common-auth",
            "/etc/group",
            "/usr/bin/dash",
            "/etc/passwd",
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/login.defs",
        ] {
            assert!(
                !is_credential_path(path),
                "{path}: read carries no rule — must be dropped as noise, not forwarded"
            );
        }
    }

    // ── NN-L-FIM-011 (AWS) ──────────────────────────────────────

    #[test]
    fn fim011_fires_on_aws_cred_read_by_unknown_process() {
        let r = NnLFim011AwsCredsRead;
        for path in &[
            "/root/.aws/credentials",
            "/root/.aws/config",
            "/home/alice/.aws/credentials",
            "/home/bob/.aws/config",
        ] {
            let v = r
                .evaluate(&fim_event_with_comm(FimOp::Opened, path, "evil"))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.severity, Severity::High);
            assert_eq!(v.action, ResponseAction::KillProcess);
            assert_eq!(v.category, "fim_credential_access");
        }
    }

    #[test]
    fn fim011_does_not_fire_on_a_delete_or_non_aws_path() {
        let r = NnLFim011AwsCredsRead;
        // A delete reads nothing and swaps nothing in; NN-AUD-286: a
        // replacement, a truncate and a chmod do fire (below).
        assert!(
            r.evaluate(&fim_event_with_comm(
                FimOp::Deleted,
                "/root/.aws/credentials",
                "evil"
            ))
            .is_none()
        );
        // Random path with "aws" in it — must NOT match the
        // /.aws/ fragment pattern.
        assert!(
            r.evaluate(&fim_event_with_comm(
                FimOp::Opened,
                "/etc/aws-cli/something",
                "evil"
            ))
            .is_none()
        );
    }

    /// External audit NN-AUD-286 (FIMR-012): the credentials replaced by a
    /// rename over them (`mv new ~/.aws/credentials`: `Modified`, FIMR-004)
    /// or truncated by path never open the watched inode, and drew no
    /// verdict.
    #[test]
    fn fim011_fires_on_replaced_credentials() {
        let v = NnLFim011AwsCredsRead
            .evaluate(&fim_event_with_comm(
                FimOp::Modified,
                "/root/.aws/credentials",
                "evil",
            ))
            .expect("a replacement fires");
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::KillProcess, Severity::High)
        );
        assert!(
            v.reasoning
                .contains("changed without being opened (Modified)"),
            "{}",
            v.reasoning
        );
        for (rule, path) in [
            (
                &NnLFim012AzureCredsRead as &dyn Rule,
                "/root/.azure/msal_token_cache.json",
            ),
            (
                &NnLFim013GcpCredsRead,
                "/root/.config/gcloud/credentials.db",
            ),
            (&NnLFim014DockerCredsRead, "/root/.docker/config.json"),
        ] {
            assert!(
                rule.evaluate(&fim_event_with_comm(FimOp::Modified, path, "evil"))
                    .is_some(),
                "{}: {path}",
                rule.id()
            );
        }
    }

    /// NN-AUD-286: a chmod or chown of the credentials (`AttrChanged`) —
    /// `chmod o+r ~/.aws/credentials` hands them to every user.
    #[test]
    fn fim011_fires_on_chmod_widening() {
        let v = NnLFim011AwsCredsRead
            .evaluate(&fim_event_with_comm(
                FimOp::AttrChanged,
                "/home/alice/.aws/credentials",
                "chmod",
            ))
            .expect("a chmod fires");
        assert_eq!(v.action, ResponseAction::KillProcess);
    }

    /// NN-AUD-286: the cloud's own CLI rewriting its credentials (`aws
    /// configure`) stays exempt, told by what the kernel executed.
    #[test]
    fn fim011_own_cli_modify_is_exempt() {
        let (_tmp, lineage) = exec_fixture(&[
            (
                100,
                "/usr/local/aws-cli/v2/2.17.0/dist/aws",
                &["aws", "configure"],
            ),
            (101, "/usr/bin/python3.12", &["python3", "/tmp/x.py"]),
        ]);
        let rules = rules_by_id(&lineage);
        let r = &rules["NN-L-FIM-011_AwsCredsRead"];
        for op in [FimOp::Modified, FimOp::AttrChanged] {
            assert!(
                r.evaluate(&written_by(op, "/root/.aws/credentials", 100, "aws"))
                    .is_none()
            );
            let v = r
                .evaluate(&written_by(op, "/root/.aws/credentials", 101, "aws"))
                .expect("python named aws fires");
            assert_eq!(v.action, ResponseAction::KillProcess);
        }
    }

    // ── NN-L-FIM-012 (Azure) ────────────────────────────────────

    #[test]
    fn fim012_fires_on_azure_cred_read_by_unknown_process() {
        let r = NnLFim012AzureCredsRead;
        for path in &[
            "/root/.azure/azureProfile.json",
            "/home/alice/.azure/accessTokens.json",
        ] {
            let v = r
                .evaluate(&fim_event_with_comm(FimOp::Opened, path, "evil"))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.severity, Severity::High);
        }
    }

    // ── NN-L-FIM-013 (GCP) ──────────────────────────────────────

    #[test]
    fn fim013_fires_on_gcp_cred_read_by_unknown_process() {
        let r = NnLFim013GcpCredsRead;
        for path in &[
            "/root/.config/gcloud/credentials.db",
            "/root/.config/gcloud/access_tokens.db",
            "/home/alice/.config/gcloud/application_default_credentials.json",
            "/home/alice/.config/gcloud/legacy_credentials/u@example.com/adc.json",
        ] {
            let v = r
                .evaluate(&fim_event_with_comm(FimOp::Opened, path, "evil"))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.severity, Severity::High);
        }
    }

    // ── NN-L-FIM-014 (Docker) ───────────────────────────────────

    #[test]
    fn fim014_fires_on_docker_cred_read_by_unknown_process() {
        let r = NnLFim014DockerCredsRead;
        for path in &[
            "/root/.docker/config.json",
            "/home/alice/.docker/config.json",
            "/var/lib/docker/credentials.json",
        ] {
            let v = r
                .evaluate(&fim_event_with_comm(FimOp::Opened, path, "evil"))
                .unwrap_or_else(|| panic!("expected fire on {path}"));
            assert_eq!(v.severity, Severity::High);
        }
    }

    // ── C5.3 cross-cutting invariants ───────────────────────────

    #[test]
    fn cred_read_rules_share_credential_access_category() {
        for r in [
            NnLFim011AwsCredsRead.category(),
            NnLFim012AzureCredsRead.category(),
            NnLFim013GcpCredsRead.category(),
            NnLFim014DockerCredsRead.category(),
        ] {
            assert_eq!(r, "fim_credential_access");
        }
    }

    #[test]
    fn fim_builder_has_twenty_six_rules() {
        // C5 shipped 9, C5.1 added 1, C5.3 added 4 → 14; Tappa 10.5
        // D3 adds NN-L-FIM-015..023 (9) → 23; Tappa 9.5.1 adds
        // NN-L-FIM-024 (anti-tamper bait) → 24; review 86 adds
        // NN-L-FIM-025 (file capability granted) → 25; lot 285 adds
        // NN-L-FIM-026 (kmod's configuration) → 26.
        let n = fim_rules(H::inert_installer_window()).len();
        assert_eq!(n, 26, "expected 26 FIM rules, got {n}");
    }

    // ── Tappa 9.5.1 — NN-L-FIM-024 anti-tamper bait ─────────────────

    /// fim_event() uses modifier_pid = 42; construct the rule with a
    /// DIFFERENT own_pid so the attacker writes (pid 42) detonate.
    const TEST_AGENT_PID: u32 = 99_999;

    #[test]
    fn fim024_fires_on_every_honeypot_path() {
        let rule = NnLFim024AntiTamperHoneypotModified::new(TEST_AGENT_PID);
        for p in HONEYPOT_PATHS {
            let v = rule
                .evaluate(&fim_event(FimOp::Modified, p))
                .unwrap_or_else(|| panic!("FIM-024 must fire on {p}"));
            assert_eq!(v.severity, Severity::Critical, "{p} severity");
            assert_eq!(v.action, ResponseAction::KillProcessTree, "{p} action");
            assert_eq!(v.rule_id, "NN-L-FIM-024_AntiTamperHoneypotModified");
        }
    }

    #[test]
    fn fim024_fires_on_create_delete_rename_too() {
        let rule = NnLFim024AntiTamperHoneypotModified::new(TEST_AGENT_PID);
        let p = "/etc/northnarrow/kill_switch.conf";
        for op in [FimOp::Created, FimOp::Deleted, FimOp::Renamed] {
            assert!(
                rule.evaluate(&fim_event(op, p)).is_some(),
                "FIM-024 must fire on {op:?} of a bait file"
            );
        }
        // Opened/Linked are not mutations → no fire.
        for op in [FimOp::Opened, FimOp::Linked] {
            assert!(
                rule.evaluate(&fim_event(op, p)).is_none(),
                "FIM-024 must NOT fire on {op:?} (not a mutation)"
            );
        }
    }

    #[test]
    fn fim024_does_not_fire_on_own_pid_backstop() {
        // own_pid == the event's modifier_pid (42) → boot-recreate
        // self-guard suppresses the verdict.
        let rule = NnLFim024AntiTamperHoneypotModified::new(42);
        assert!(
            rule.evaluate(&fim_event(FimOp::Created, "/run/northnarrow/pause.flag"))
                .is_none(),
            "FIM-024 must NOT fire when modifier_pid == own_pid"
        );
    }

    /// Lot 373 (named, the rc7 soak: the agent's own re-creation of the
    /// `/run` pair judged "created with no record, writer unknown",
    /// Critical, COMBAT, "would isolate the host" at every boot): a bait
    /// created with no kernel record of its writer is never Critical on the
    /// unknown writer alone — holding the bait's own content it is High,
    /// Log, "writer unknown", and raises no COMBAT; holding anything else
    /// (or a content not read) it stays Critical and says the writer is
    /// unknown. A creation the kernel recorded (a root shell's `touch`)
    /// stays Critical, as does every other mutation.
    #[test]
    fn fim024_an_unknown_writer_s_own_bait_is_high_never_combat() {
        use crate::posture::triggers::TriggerDetector;
        use nn_model::posture_types::TriggerType;
        let rule = NnLFim024AntiTamperHoneypotModified::new(TEST_AGENT_PID);
        let created = |pid: u32, ts: u64| {
            let Event::Fim(mut fe) = fim_event(FimOp::Created, "/run/northnarrow/pause.flag")
            else {
                unreachable!()
            };
            (fe.modifier_pid, fe.timestamp_ns) = (pid, ts);
            if pid == 0 {
                fe.modifier_comm.clear();
            }
            fe
        };
        let det = TriggerDetector::<H>::with_exempt_and_auth(
            crate::posture::exempt::ExemptPids::default(),
            AuthSessionTracker::new("/nonexistent-proc-373"),
        );
        // the agent's own content, found at a look: High, nothing to act on
        let own = created(0, 373_001);
        super::super::unknown_writer::keep(&own, true);
        let v = rule.evaluate(&Event::Fim(own.clone())).expect("recorded");
        assert_eq!(
            (v.severity, v.action.clone()),
            (Severity::High, ResponseAction::Log)
        );
        assert!(
            v.reasoning.contains("writer unknown") && v.reasoning.contains("no hostile content")
        );
        assert!(!is_decisive_bait_tamper(&own));
        assert!(
            !det.detect(&Event::Fim(own), &[])
                .contains(&TriggerType::ControlSurfaceTamper)
        );
        // a hostile content, or one not read: Critical, the writer said unknown
        for (fe, why) in [
            (created(0, 373_002), "hostile"),
            (created(0, 373_003), "not read"),
        ] {
            if why == "hostile" {
                super::super::unknown_writer::keep(&fe, false);
            }
            let v = rule.evaluate(&Event::Fim(fe.clone())).expect("fires");
            assert_eq!(
                (v.severity, v.action.clone()),
                (Severity::Critical, ResponseAction::KillProcessTree),
                "{why}"
            );
            assert!(v.reasoning.contains("writer unknown"), "{why}");
            assert!(
                det.detect(&Event::Fim(fe), &[])
                    .contains(&TriggerType::ControlSurfaceTamper),
                "{why}"
            );
        }
        // the attack shape: another process creates the runtime file (the
        // kernel's record names it) — Critical, COMBAT, even with the
        // bait's own content
        let by_shell = created(4242, 373_004);
        super::super::unknown_writer::keep(&by_shell, true);
        let v = rule.evaluate(&Event::Fim(by_shell.clone())).expect("fires");
        assert_eq!(v.severity, Severity::Critical);
        assert!(!v.reasoning.contains("writer unknown"));
        assert!(
            det.detect(&Event::Fim(by_shell), &[])
                .contains(&TriggerType::ControlSurfaceTamper)
        );
    }

    #[test]
    fn fim024_does_not_fire_on_non_honeypot_path() {
        let rule = NnLFim024AntiTamperHoneypotModified::new(TEST_AGENT_PID);
        // Same dirs, different (real-looking) filenames must not match.
        for p in [
            "/etc/northnarrow/agent.conf",
            "/var/lib/northnarrow/canaries.jsonl",
            "/run/northnarrow/agent.pid",
            "/etc/northnarrow/kill_switch.conf.bak",
        ] {
            assert!(
                rule.evaluate(&fim_event(FimOp::Modified, p)).is_none(),
                "FIM-024 must NOT fire on non-bait path {p}"
            );
        }
    }

    #[test]
    fn fim024_reasoning_maps_t1562_001() {
        let rule = NnLFim024AntiTamperHoneypotModified::new(TEST_AGENT_PID);
        let v = rule
            .evaluate(&fim_event(FimOp::Modified, HONEYPOT_PATHS[0]))
            .expect("fires");
        assert!(
            v.reasoning.contains("T1562.001"),
            "reasoning must map MITRE T1562.001, got: {}",
            v.reasoning
        );
    }

    /// Static-leak contract: no attacker-readable verdict string (rule
    /// name, category, reasoning, or bait PATHS) may reveal the
    /// deception. The immutable rule ID is the operator-facing telemetry
    /// key and is deliberately OUTSIDE this contract.
    #[test]
    fn fim024_user_visible_strings_have_no_deception_leak() {
        let banned = ["honeypot", "decoy", "canary", "bait", "trap"];
        let rule = NnLFim024AntiTamperHoneypotModified::new(TEST_AGENT_PID);
        let v = rule
            .evaluate(&fim_event(FimOp::Modified, HONEYPOT_PATHS[0]))
            .expect("fires");
        let mut surfaces = vec![
            rule.name().to_lowercase(),
            rule.category().to_lowercase(),
            v.reasoning.to_lowercase(),
        ];
        surfaces.extend(HONEYPOT_PATHS.iter().map(|p| p.to_lowercase()));
        for s in &surfaces {
            for b in banned {
                assert!(
                    !s.contains(b),
                    "leaky term {b:?} in attacker-visible string {s:?}"
                );
            }
        }
    }

    #[test]
    fn fim024_honeypot_paths_are_ten_unique() {
        let set: std::collections::BTreeSet<_> = HONEYPOT_PATHS.iter().collect();
        assert_eq!(set.len(), 10, "expected 10 unique honeypot paths");
    }

    // ── Tappa 10.5 D3 — table-driven coverage (§13 Q8) ──────────────
    //
    // The 9 new FIM rules (NN-L-FIM-015..023) are a homogeneous
    // path-pattern family, so per §13 Q8 they're covered by a single
    // `(rule, op, path, comm, expect)` table rather than 27
    // near-identical bespoke pairs. Each row asserts either a fired
    // verdict (severity + action) or no fire. Positive, negative
    // (wrong path / wrong op) cases are all rows. Since review 85 a
    // client's own access is exempted by [`OwnClient`] on what the kernel
    // executed, so these rows fire whatever the comm.

    /// Expected outcome of a table row.
    enum Expect {
        Fire(Severity, ResponseAction),
        NoFire,
    }

    fn run_d3_case(rule: &dyn Rule, op: FimOp, path: &str, comm: &str, expect: Expect) {
        let ev = fim_event_with_comm(op, path, comm);
        let got = rule.evaluate(&ev);
        match expect {
            Expect::Fire(sev, act) => {
                let v = got.unwrap_or_else(|| {
                    panic!(
                        "{} should fire on op={op:?} path={path} comm={comm}",
                        rule.id()
                    )
                });
                assert_eq!(v.severity, sev, "{} severity", rule.id());
                assert_eq!(v.action, act, "{} action", rule.id());
                assert_eq!(v.event_filename, path, "{} event_filename", rule.id());
            }
            Expect::NoFire => assert!(
                got.is_none(),
                "{} must NOT fire on op={op:?} path={path} comm={comm}",
                rule.id()
            ),
        }
    }

    #[test]
    fn d3_fim_rules_table() {
        use Expect::{Fire, NoFire};
        use FimOp::*;
        use ResponseAction::{KillProcess, KillProcessTree, Log};

        // Each tuple: (rule, op, path, modifier_comm, expect).
        // `attacker` is the canonical non-allowlisted modifier comm.
        #[allow(clippy::type_complexity)]
        let cases: Vec<(Box<dyn Rule>, FimOp, &str, &str, Expect)> = vec![
            // FIM-015 browser creds — read/write by non-browser fires;
            // browser comm exempt; wrong path / wrong op no-fire.
            (
                Box::new(NnLFim015BrowserCredsAccessed),
                Opened,
                "/home/u/.config/google-chrome/Default/Login Data",
                "curl",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim015BrowserCredsAccessed),
                Modified,
                "/home/u/.mozilla/firefox/p.default/logins.json",
                "python3",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim015BrowserCredsAccessed),
                Opened,
                "/home/u/.mozilla/firefox/p.default/key4.db",
                "firefox",
                Fire(Severity::High, KillProcess), // review 85: exempted by OwnClient, not by comm
            ),
            (
                Box::new(NnLFim015BrowserCredsAccessed),
                Opened,
                "/home/u/Documents/notes.txt",
                "curl",
                NoFire, // not a cred store
            ),
            (
                Box::new(NnLFim015BrowserCredsAccessed),
                Deleted,
                "/home/u/.config/google-chrome/Default/Login Data",
                "curl",
                NoFire, // op outside {Opened, Modified}
            ),
            // FIM-016 password manager DB.
            (
                Box::new(NnLFim016PasswordManagerDbAccessed),
                Opened,
                "/home/u/secrets.kdbx",
                "cat",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim016PasswordManagerDbAccessed),
                Opened,
                "/home/u/.password-store/aws/key.gpg",
                "exfil",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim016PasswordManagerDbAccessed),
                Opened,
                "/home/u/secrets.kdbx",
                "keepassxc",
                Fire(Severity::High, KillProcess), // review 85: exempted by OwnClient, not by comm
            ),
            // FIM-017 GPG keyring.
            (
                Box::new(NnLFim017GpgKeyringAccessed),
                Opened,
                "/home/u/.gnupg/private-keys-v1.d/abc.key",
                "scp",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim017GpgKeyringAccessed),
                Opened,
                "/home/u/.gnupg/pubring.kbx",
                "gpg",
                Fire(Severity::High, KillProcess), // review 85: exempted by OwnClient, not by comm
            ),
            // FIM-018 lastlog tamper — Modified by non-login fires;
            // login-session comm exempt.
            (
                Box::new(NnLFim018LastlogTampered),
                Modified,
                "/var/log/lastlog",
                "dd",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim018LastlogTampered),
                Modified,
                "/var/log/lastlog",
                "login",
                Fire(Severity::High, KillProcess), // review 85: exempted by OwnClient, not by comm
            ),
            (
                Box::new(NnLFim018LastlogTampered),
                Created,
                "/var/log/lastlog",
                "dd",
                NoFire, // only Modified
            ),
            // FIM-019 wtmp/btmp tamper.
            (
                Box::new(NnLFim019WtmpBtmpTampered),
                Modified,
                "/var/log/wtmp",
                "sed",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim019WtmpBtmpTampered),
                Modified,
                "/var/log/btmp",
                "sshd",
                Fire(Severity::High, KillProcess), // review 85: exempted by OwnClient, not by comm
            ),
            (
                Box::new(NnLFim019WtmpBtmpTampered),
                Modified,
                "/var/log/btmp",
                "sshd-session",
                Fire(Severity::High, KillProcess), // review 85: exempted by OwnClient, not by comm
            ),
            // Review item 38: systemd's pre-exec child of a getty unit
            // writes the UtmpIdentifier= record as `(agetty)`.
            (
                Box::new(NnLFim019WtmpBtmpTampered),
                Modified,
                "/var/log/wtmp",
                "(agetty)",
                Fire(Severity::High, KillProcess), // review 85: exempted by OwnClient, not by comm
            ),
            (
                Box::new(NnLFim018LastlogTampered),
                Modified,
                "/var/log/lastlog",
                "(login)",
                Fire(Severity::High, KillProcess), // review 85: exempted by OwnClient, not by comm
            ),
            // systemd-update-utmp's boot runlevel record, under its
            // truncated 15-character comm.
            (
                Box::new(NnLFim019WtmpBtmpTampered),
                Modified,
                "/var/log/wtmp",
                "systemd-update-",
                Fire(Severity::High, KillProcess), // review 85: exempted by OwnClient, not by comm
            ),
            // The parenthesized form only unwraps to a legit name: a
            // foreign tool stays detected, and one layer is stripped.
            (
                Box::new(NnLFim019WtmpBtmpTampered),
                Modified,
                "/var/log/wtmp",
                "(sed)",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim019WtmpBtmpTampered),
                Modified,
                "/var/log/wtmp",
                "((agetty))",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim019WtmpBtmpTampered),
                Modified,
                "/var/log/wtmp",
                "(agetty",
                Fire(Severity::High, KillProcess),
            ),
            // FIM-020 shell history cleared — Delete/Rename fires;
            // Modified (normal append) does not.
            (
                Box::new(NnLFim020ShellHistoryCleared),
                Deleted,
                "/home/u/.bash_history",
                "bash",
                Fire(Severity::Medium, Log),
            ),
            (
                Box::new(NnLFim020ShellHistoryCleared),
                Renamed,
                "/home/u/.zsh_history",
                "mv",
                Fire(Severity::Medium, Log),
            ),
            (
                Box::new(NnLFim020ShellHistoryCleared),
                Modified,
                "/home/u/.bash_history",
                "bash",
                NoFire, // normal append, not a clear
            ),
            // FIM-021 PAM module — Created/Modified .so under security/
            // is Critical.
            (
                Box::new(NnLFim021PamModuleModified),
                Modified,
                "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
                "attacker",
                Fire(Severity::Critical, KillProcessTree),
            ),
            (
                Box::new(NnLFim021PamModuleModified),
                Created,
                "/lib/security/pam_evil.so",
                "attacker",
                Fire(Severity::Critical, KillProcessTree),
            ),
            (
                Box::new(NnLFim021PamModuleModified),
                Modified,
                "/etc/security/limits.conf",
                "attacker",
                NoFire, // under security/ but not a .so
            ),
            // FIM-022 ld.so.preload — exact path, Created/Modified,
            // Critical, no comm exemption.
            (
                Box::new(NnLFim022LdSoPreloadModified),
                Created,
                "/etc/ld.so.preload",
                "attacker",
                Fire(Severity::Critical, KillProcessTree),
            ),
            (
                Box::new(NnLFim022LdSoPreloadModified),
                Modified,
                "/etc/ld.so.preload",
                "root-but-still-fires",
                Fire(Severity::Critical, KillProcessTree),
            ),
            (
                Box::new(NnLFim022LdSoPreloadModified),
                Modified,
                "/etc/ld.so.conf",
                "attacker",
                NoFire, // similar name, different file
            ),
            // FIM-023 systemd timer.
            (
                Box::new(NnLFim023SystemdTimerCreated),
                Created,
                "/etc/systemd/system/backdoor.timer",
                "attacker",
                Fire(Severity::High, KillProcess),
            ),
            (
                Box::new(NnLFim023SystemdTimerCreated),
                Created,
                "/etc/systemd/system/backdoor.service",
                "attacker",
                NoFire, // .service is NN-L-FIM-009's job, not -023
            ),
        ];

        for (rule, op, path, comm, expect) in cases {
            run_d3_case(rule.as_ref(), op, path, comm, expect);
        }
    }

    // ── review 49 — package-manager writes are recorded, not killed ──

    /// A FIM event written by `pid`, against a lineage tracker whose
    /// `/proc` is a temp dir: the spawn cache answers the lineage, and
    /// `/proc` shows only the package managers, running (NN-AUD-284: the
    /// carve-out covers a write while the transaction runs).
    fn pkg_fixture() -> (tempfile::TempDir, AuthSessionTracker) {
        let tmp = tempfile::TempDir::new().unwrap();
        let t = AuthSessionTracker::new(tmp.path());
        // apt-get (100) → dpkg (200) → postinst sh (300) → systemctl (400)
        t.ingest_spawn(100, 1, "/usr/bin/apt-get", 1);
        t.ingest_spawn(200, 100, "/usr/bin/dpkg", 2);
        t.ingest_spawn(300, 200, "/bin/sh", 3);
        t.ingest_spawn(400, 300, "/usr/bin/systemctl", 4);
        // an unrelated root shell (500) → cp (600)
        t.ingest_spawn(500, 1, "/usr/bin/bash", 5);
        t.ingest_spawn(600, 500, "/usr/bin/cp", 6);
        running_proc(tmp.path(), 100, 1);
        running_proc(tmp.path(), 200, 100);
        (tmp, t)
    }

    /// `/proc/<pid>` of a running process (state `S`).
    fn running_proc(dir: &std::path::Path, pid: u32, ppid: u32) {
        let pid_dir = dir.join(pid.to_string());
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(
            pid_dir.join("stat"),
            format!("{pid} (p) S {ppid} {pid} {pid} 0 -1 0\n"),
        )
        .unwrap();
    }

    fn written_by(op: FimOp, path: &str, pid: u32, comm: &str) -> Event {
        let Event::Fim(mut fe) = fim_event_with_comm(op, path, comm) else {
            unreachable!()
        };
        fe.modifier_pid = pid;
        Event::Fim(fe)
    }

    fn rules_by_id(lineage: &AuthSessionTracker) -> HashMap<&'static str, Box<dyn Rule>> {
        fim_rules_with_lineage(H::inert_installer_window(), lineage.clone())
            .into_iter()
            .map(|r| (r.id(), r))
            .collect()
    }

    /// Named test (lot 285): NN-L-FIM-026 — a write in kmod's configuration
    /// directories outside a package transaction is a High record, inside
    /// one a Low record; never a kill; other paths and reads are not its.
    #[test]
    fn fim026_records_a_modprobe_d_write_outside_a_package_transaction() {
        let (_tmp, lineage) = pkg_fixture();
        let rules = rules_by_id(&lineage);
        let r = &rules["NN-L-FIM-026_ModprobeConfigWritten"];
        for path in [
            "/etc/modprobe.d/evil.conf",
            "/run/modprobe.d/x.conf",
            "/lib/modprobe.d/x.conf",
            "/usr/lib/modprobe.d/x.conf",
            "/usr/local/lib/modprobe.d/x.conf",
            "/etc/modprobe.conf",
        ] {
            for op in [
                FimOp::Created,
                FimOp::Modified,
                FimOp::Deleted,
                FimOp::Linked,
            ] {
                let v = r
                    .evaluate(&written_by(op, path, 600, "tee"))
                    .unwrap_or_else(|| panic!("{path} {op:?}"));
                assert_eq!(
                    (v.action, v.severity),
                    (ResponseAction::Log, Severity::High),
                    "{path}"
                );
                assert!(v.reasoning.contains("outside a package transaction"));
                let v = r.evaluate(&written_by(op, path, 200, "dpkg")).unwrap();
                assert_eq!(
                    (v.action, v.severity),
                    (ResponseAction::Log, Severity::Low),
                    "{path}"
                );
            }
        }
        // a rename into the directory: by its destination
        let Event::Fim(mut fe) = written_by(FimOp::Renamed, "/etc/x.tmp", 600, "mv") else {
            unreachable!()
        };
        fe.dest_path = Some("/etc/modprobe.d/x.conf".into());
        let v = r.evaluate(&Event::Fim(fe)).expect("renamed in");
        assert_eq!(v.severity, Severity::High);
        for other in [
            "/etc/modprobe.d.bak/x.conf",
            "/etc/modprobe.conf.bak",
            "/etc/modules-load.d/x.conf",
            "/etc/systemd/system/x.service",
        ] {
            assert!(
                r.evaluate(&written_by(FimOp::Created, other, 600, "tee"))
                    .is_none(),
                "{other}"
            );
        }
        assert!(
            r.evaluate(&written_by(
                FimOp::Opened,
                "/etc/modprobe.d/x.conf",
                600,
                "cat"
            ))
            .is_none()
        );
        // the FIM paths shipped watch every directory
        let shipped = include_str!(concat!(env!("NN_REPO_ROOT"), "/configs/fim-paths.v1"));
        for d in [
            "/etc/modprobe.d",
            "/run/modprobe.d",
            "/lib/modprobe.d",
            "/usr/lib/modprobe.d",
            "/usr/local/lib/modprobe.d",
        ] {
            assert!(shipped.lines().any(|l| l.trim() == d), "{d} not watched");
        }
    }

    /// Lot 348 (the alpha's container hosts: `apt install docker.io` on
    /// Ubuntu 22.04 and 26.04): a maintainer script's `adduser` runs the
    /// account tools (`useradd`, `usermod`, `chage`, `chfn`), whose writes
    /// of `/etc/passwd` and `/etc/shadow` were Log + High — the account-tool
    /// wrapper turned the kill into a Log at the rule's severity, and the
    /// package wrapper outside it passes every Log through, so the
    /// transaction's Low never applied. A package transaction's account
    /// tool is Low (the catalogue's "a package transaction at Low"); the
    /// same tools run by root outside one stay High, any other writer keeps
    /// the kill.
    #[test]
    fn account_tools_in_a_package_transaction_are_recorded_low() {
        let (_tmp, lineage) = pkg_fixture();
        // dpkg (200) → postinst sh (300) → adduser (310) → the tools
        lineage.ingest_spawn(310, 300, "/usr/sbin/adduser", 7);
        let tools = [
            (311, "/usr/sbin/useradd", "useradd"),
            (312, "/usr/sbin/usermod", "usermod"),
            (313, "/usr/bin/chage", "chage"),
            (314, "/usr/bin/chfn", "chfn"),
            (315, "/usr/sbin/groupadd", "groupadd"),
            // the mini-hunt: a postinst's `systemd-sysusers` (debhelper's
            // dh_installsysusers, Debian 13 and Ubuntu 24.04 on)
            (316, "/usr/bin/systemd-sysusers", "systemd-sysusers"),
        ];
        for (pid, exe, _) in tools {
            lineage.ingest_spawn(pid, 310, exe, 8);
        }
        // the same useradd from the unrelated root shell (500)
        lineage.ingest_spawn(510, 500, "/usr/sbin/useradd", 9);
        let rules = rules_by_id(&lineage);
        let fim003 = &rules["NN-L-FIM-003_SensitiveConfigModified"];
        let fim018 = &rules["NN-L-FIM-018_LastlogTampered"];
        for (pid, _, comm) in tools {
            for (rule, path) in [
                (fim003, "/etc/passwd"),
                (fim003, "/etc/shadow"),
                // the mini-hunt: useradd resets the new uid's lastlog entry
                (fim018, "/var/log/lastlog"),
            ] {
                let v = rule
                    .evaluate(&written_by(FimOp::Modified, path, pid, comm))
                    .unwrap_or_else(|| panic!("{comm} {path} recorded"));
                assert_eq!(
                    (v.action, v.severity),
                    (ResponseAction::Log, Severity::Low),
                    "{comm} {path}: {}",
                    v.reasoning
                );
                assert!(v.reasoning.contains("package manager"), "{}", v.reasoning);
            }
        }
        // CONTROLS: root's useradd outside a transaction — Log, High
        for (rule, path) in [(fim003, "/etc/passwd"), (fim018, "/var/log/lastlog")] {
            let v = rule
                .evaluate(&written_by(FimOp::Modified, path, 510, "useradd"))
                .unwrap();
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::Log, Severity::High),
                "{path}: {}",
                v.reasoning
            );
            assert!(v.reasoning.contains("account tool /usr/sbin/useradd"));
            assert!(!v.reasoning.contains("package"), "{}", v.reasoning);
            // a foreign writer: the kill, in a transaction or not
            for pid in [600, 300] {
                let v = rule
                    .evaluate(&written_by(FimOp::Modified, path, pid, "useradd"))
                    .unwrap();
                if rule.id() == fim003.id() && pid == 300 {
                    // the postinst's own shell: the package wrapper's Low
                    assert_eq!(v.severity, Severity::Low, "{}", v.reasoning);
                } else {
                    assert_ne!(v.action, ResponseAction::Log, "{path} {pid}");
                }
            }
        }
    }

    /// The shapes the lab saw dpkg killed for (FIM-007/009/021), plus the
    /// other wrapped rules, each written by dpkg or one of its children.
    #[test]
    fn package_manager_writes_are_logged_not_killed() {
        let (_tmp, lineage) = pkg_fixture();
        let rules = rules_by_id(&lineage);
        let cases: &[(&str, FimOp, &str, u32, &str)] = &[
            (
                "NN-L-FIM-009_SystemdUnitDropped",
                FimOp::Created,
                "/usr/lib/systemd/system/rsync.service.dpkg-new",
                200,
                "dpkg",
            ),
            (
                "NN-L-FIM-009_SystemdUnitDropped",
                FimOp::Created,
                "/etc/systemd/system/multi-user.target.wants/x.service",
                400,
                "systemctl",
            ),
            (
                "NN-L-FIM-007_CronDropInCreated",
                FimOp::Created,
                "/etc/cron.d/e2scrub_all",
                200,
                "dpkg",
            ),
            (
                "NN-L-FIM-021_PamModuleModified",
                FimOp::Created,
                "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
                200,
                "dpkg",
            ),
            (
                "NN-L-FIM-008_KernelModuleModified",
                FimOp::Created,
                "/lib/modules/6.8.0-146-generic/kernel/fs/x.ko",
                200,
                "dpkg",
            ),
            (
                "NN-L-FIM-003_SensitiveConfigModified",
                FimOp::Modified,
                "/etc/passwd",
                300,
                "useradd",
            ),
            (
                "NN-L-FIM-001_SystemBinaryModified",
                FimOp::Modified,
                "/usr/bin/rsync",
                200,
                "dpkg",
            ),
            // Lab PR 188: the COMBAT restore link (watched with its
            // /etc/alternatives entry) re-pointed by a postinst's
            // update-alternatives — recorded; by anyone else, killed.
            (
                "NN-L-FIM-001_SystemBinaryModified",
                FimOp::Modified,
                "/usr/sbin/iptables-restore",
                300,
                "update-alternat",
            ),
        ];
        for (id, op, path, pid, comm) in cases {
            let rule = rules.get(id).unwrap_or_else(|| panic!("{id} missing"));
            let killer = built(rule.as_ref(), &written_by(*op, path, 600, "cp"))
                .unwrap_or_else(|| panic!("{id} must fire on {path}"));
            assert_ne!(
                killer.action,
                ResponseAction::Log,
                "{id}: foreign writer keeps its response"
            );
            let v = built(rule.as_ref(), &written_by(*op, path, *pid, comm))
                .unwrap_or_else(|| panic!("{id} must still record {path}"));
            assert_eq!(v.rule_id, *id);
            assert_eq!(v.action, ResponseAction::Log, "{id} on {path}");
            assert_eq!(v.severity, Severity::Low, "{id} on {path}");
            assert!(v.reasoning.contains("package manager"), "{}", v.reasoning);
        }
    }

    /// Lot 283b: the verdict with the response the rule built, before a
    /// switch held it ([`SwitchHeld`]) — what a signed `enforce` runs.
    fn built(rule: &dyn Rule, e: &Event) -> Option<Verdict> {
        crate::decision::response_policy::take_held();
        let mut v = rule.evaluate(e)?;
        if let Some(h) = crate::decision::response_policy::take_held() {
            v.action = h.action;
        }
        Some(v)
    }

    /// Lot 283b: NN-L-FIM-007 and NN-L-FIM-009 record a foreign writer at
    /// High, the kill of the writer held behind their switch (a signed
    /// `enforce` gives it back); a package transaction's write stays Low
    /// with nothing held, so `enforce` never kills dpkg.
    #[test]
    fn fim007_and_fim009_hold_the_writer_s_kill_outside_the_carve_outs() {
        use crate::decision::response_policy::take_held;
        let (_tmp, lineage) = pkg_fixture();
        let rules = rules_by_id(&lineage);
        for (id, path, switch) in [
            (
                "NN-L-FIM-007_CronDropInCreated",
                "/etc/cron.d/backup",
                FIM_007_KILL,
            ),
            (
                "NN-L-FIM-009_SystemdUnitDropped",
                "/etc/systemd/system/k3s.service",
                FIM_009_KILL,
            ),
        ] {
            let rule = &rules[id];
            take_held();
            let v = rule
                .evaluate(&written_by(FimOp::Created, path, 600, "tee"))
                .unwrap_or_else(|| panic!("{id} fires"));
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::Log, Severity::High),
                "{id}"
            );
            assert!(v.reasoning.contains("after the write"), "{}", v.reasoning);
            let h = take_held().unwrap_or_else(|| panic!("{id}: held"));
            assert_eq!(h.action, ResponseAction::KillProcess, "{id}");
            assert_eq!(h.switch, switch.held, "{id}");
            let v = rule
                .evaluate(&written_by(FimOp::Created, path, 200, "dpkg"))
                .unwrap_or_else(|| panic!("{id} records dpkg"));
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::Log, Severity::Low),
                "{id}"
            );
            assert!(take_held().is_none(), "{id}: dpkg's write holds no kill");
        }
    }

    /// The carve-out reads the kernel-resolved lineage, never comm: a
    /// process merely NAMED dpkg is still killed.
    #[test]
    fn comm_named_dpkg_is_not_trusted() {
        let (_tmp, lineage) = pkg_fixture();
        let rules = rules_by_id(&lineage);
        let v = built(
            rules["NN-L-FIM-009_SystemdUnitDropped"].as_ref(),
            &written_by(
                FimOp::Created,
                "/etc/systemd/system/evil.service",
                600,
                "dpkg",
            ),
        )
        .unwrap();
        assert_eq!(v.action, ResponseAction::KillProcess);
    }

    /// `/etc/ld.so.preload` stays a kill even for dpkg: no mainstream
    /// package ships it, and it is the LD_PRELOAD-rootkit signature.
    #[test]
    fn ld_so_preload_is_not_carved_out() {
        let (_tmp, lineage) = pkg_fixture();
        let rules = rules_by_id(&lineage);
        let v = rules["NN-L-FIM-022_LdSoPreloadModified"]
            .evaluate(&written_by(
                FimOp::Created,
                "/etc/ld.so.preload",
                200,
                "dpkg",
            ))
            .unwrap();
        assert_eq!(v.action, ResponseAction::KillProcessTree);
    }

    /// A rule's own Log verdict passes through untouched, and the wrapper
    /// keeps id / name / category of the rule it wraps.
    #[test]
    fn package_managed_wrapper_is_transparent_otherwise() {
        struct AlwaysLog;
        impl Rule for AlwaysLog {
            fn id(&self) -> &'static str {
                "TEST-LOG"
            }
            fn name(&self) -> &'static str {
                "always log"
            }
            fn category(&self) -> &'static str {
                "test"
            }
            fn attack(&self) -> &'static [AttackRef] {
                &[]
            }
            fn evaluate(&self, event: &Event) -> Option<Verdict> {
                let fe = as_fim(event)?;
                Some(fim_verdict(
                    self,
                    fe,
                    ResponseAction::Log,
                    Severity::High,
                    "own reasoning",
                ))
            }
        }
        let (_tmp, lineage) = pkg_fixture();
        let w = PackageManaged::new(Box::new(AlwaysLog), lineage);
        assert_eq!(
            (w.id(), w.name(), w.category()),
            ("TEST-LOG", "always log", "test")
        );
        let v = w
            .evaluate(&written_by(FimOp::Modified, "/etc/passwd", 200, "dpkg"))
            .unwrap();
        assert_eq!(v.severity, Severity::High);
        assert_eq!(v.reasoning, "own reasoning");
    }

    /// Tappa 10.9 step 1 (design Q8): a credential-store open found by the
    /// file-open sensor's name table (any home) is reported at the same
    /// severity but never acted on; the same open of a watched file still
    /// kills.
    #[test]
    fn wide_coverage_cred_read_is_reported_not_killed() {
        let watched = fim_event_with_comm(FimOp::Opened, "/root/.aws/credentials", "cat");
        let v = NnLFim011AwsCredsRead
            .evaluate(&watched)
            .expect("watched read fires");
        assert_eq!(v.action, ResponseAction::KillProcess);
        let mut wide =
            fim_event_with_comm(FimOp::Opened, "/home/alice/.aws/credentials", "python3");
        if let Event::Fim(fe) = &mut wide {
            fe.wide_coverage = true;
        }
        let v = NnLFim011AwsCredsRead
            .evaluate(&wide)
            .expect("wide-coverage read fires");
        assert_eq!(v.action, ResponseAction::Log);
        assert_eq!(v.severity, Severity::High);
        assert_eq!(v.event_filename, "/home/alice/.aws/credentials");
    }

    /// Q8, decided 2026-10-12: a wide-coverage credential read by another,
    /// non-root user is acted on; the owner's own read and root's (backups)
    /// are only reported, and so is a read whose owner is unknown.
    #[test]
    fn foreign_non_root_cred_read_is_acted_on() {
        let read = |reader: u32, owner: Option<u32>| {
            let mut e = fim_event_with_comm(FimOp::Opened, "/home/alice/.aws/credentials", "cat");
            if let Event::Fim(fe) = &mut e {
                fe.wide_coverage = true;
                fe.modifier_uid = reader;
                fe.owner_uid = owner;
            }
            NnLFim011AwsCredsRead.evaluate(&e).expect("fires")
        };
        let v = read(1001, Some(1000));
        assert_eq!(v.action, ResponseAction::KillProcess);
        assert!(
            v.reasoning
                .contains("uid 1001 read a file owned by uid 1000")
        );
        assert_eq!(read(1000, Some(1000)).action, ResponseAction::Log);
        assert_eq!(read(0, Some(1000)).action, ResponseAction::Log);
        assert_eq!(read(1001, None).action, ResponseAction::Log);
    }

    /// Q8: a non-root reader that holds a DAC capability on the host reads
    /// as root does (restic run as its own user with CAP_DAC_READ_SEARCH):
    /// reported, not acted on.
    #[test]
    fn dac_capable_reader_is_treated_as_root() {
        let mut e = fim_event_with_comm(FimOp::Opened, "/home/alice/.aws/credentials", "restic");
        if let Event::Fim(fe) = &mut e {
            fe.wide_coverage = true;
            fe.modifier_uid = 998;
            fe.owner_uid = Some(1000);
            fe.reader_dac_capable = true;
        }
        let v = NnLFim011AwsCredsRead.evaluate(&e).expect("fires");
        assert_eq!(v.action, ResponseAction::Log);
        assert!(!v.reasoning.contains("read a file owned by"));
    }

    // ── review 52 — interactive admin writes are recorded, not killed ──

    /// `/proc` entries for an interactive admin session: login uid 1000
    /// and, unless `tty_nr` is 0, a terminal.
    fn session_proc(dir: &std::path::Path, pid: u32, ppid: u32, tty_nr: i64) {
        let pid_dir = dir.join(pid.to_string());
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(pid_dir.join("loginuid"), "1000").unwrap();
        std::fs::write(
            pid_dir.join("stat"),
            format!("{pid} (w) S {ppid} {pid} {pid} {tty_nr} -1 0\n"),
        )
        .unwrap();
    }

    /// bash (700) → sudo (710) → vim (720, terminal) | apt-get (730) →
    /// dpkg (740) | tee (750, no terminal); bash (500) → cp (600): a root
    /// shell with a terminal and a login uid but no elevation binary.
    fn admin_fixture() -> (tempfile::TempDir, AuthSessionTracker) {
        let (tmp, t) = pkg_fixture();
        t.ingest_spawn(700, 1, "/usr/bin/bash", 7);
        t.ingest_host_exec(710, 700, "/usr/bin/sudo", (8, 8), 1000, 0);
        // lot 351: what sudo ran as root after authenticating (the kernel's
        // fork record of each, `AuthSessionTracker::is_interactive_admin`)
        t.ingest_first_exec(720, 710, "/usr/bin/vim.basic", 9, 0);
        t.ingest_first_exec(730, 710, "/usr/bin/apt-get", 10, 0);
        t.ingest_spawn(740, 730, "/usr/bin/dpkg", 11);
        t.ingest_first_exec(750, 710, "/usr/bin/tee", 12, 0);
        session_proc(tmp.path(), 720, 710, 34816);
        session_proc(tmp.path(), 740, 730, 34816);
        session_proc(tmp.path(), 750, 710, 0);
        session_proc(tmp.path(), 600, 500, 34816);
        (tmp, t)
    }

    #[test]
    fn interactive_admin_config_writes_are_logged_at_rule_severity() {
        let (_tmp, lineage) = admin_fixture();
        let rules = rules_by_id(&lineage);
        let cases: &[(&str, FimOp, &str)] = &[
            (
                "NN-L-FIM-003_SensitiveConfigModified",
                FimOp::Modified,
                "/etc/passwd",
            ),
            (
                "NN-L-FIM-007_CronDropInCreated",
                FimOp::Created,
                "/etc/cron.d/backup",
            ),
            (
                "NN-L-FIM-009_SystemdUnitDropped",
                FimOp::Created,
                "/etc/systemd/system/backup.service",
            ),
            (
                "NN-L-FIM-023_SystemdTimerCreated",
                FimOp::Created,
                "/etc/systemd/system/backup.timer",
            ),
        ];
        for (id, op, path) in cases {
            let rule = rules.get(id).unwrap_or_else(|| panic!("{id} missing"));
            let killed = built(rule.as_ref(), &written_by(*op, path, 600, "cp"))
                .unwrap_or_else(|| panic!("{id} must fire on {path}"));
            assert_ne!(
                killed.action,
                ResponseAction::Log,
                "{id}: root shell, no sudo"
            );
            let no_tty = built(rule.as_ref(), &written_by(*op, path, 750, "tee")).unwrap();
            assert_ne!(no_tty.action, ResponseAction::Log, "{id}: no terminal");
            let v = built(rule.as_ref(), &written_by(*op, path, 720, "vim")).unwrap();
            assert_eq!(v.action, ResponseAction::Log, "{id} on {path}");
            assert_eq!(v.severity, killed.severity, "{id} keeps its severity");
            assert!(
                v.reasoning
                    .contains("interactive sudo/su session (login uid 1000, terminal)"),
                "{}",
                v.reasoning
            );
        }
    }

    /// The review of #560 (A): a sudo whose caller was already root (a
    /// local privilege escalation at the user's terminal, then `sudo tee
    /// /etc/passwd`) holds no kill — root's sudo asks for no credential.
    /// Nor (the re-check 1 of #560, H(b)) does a sudo whose exec had no
    /// image. The administrator's sudo (710) still does.
    #[test]
    fn root_s_own_sudo_holds_no_fim_kill() {
        let (tmp, lineage) = admin_fixture();
        lineage.ingest_first_exec(760, 700, "/home/alice/lpe", 13, 1000);
        lineage.ingest_host_exec(760, 700, "/usr/bin/sudo", (14, 13), 0, 0);
        lineage.ingest_first_exec(770, 760, "/usr/bin/tee", 15, 0);
        session_proc(tmp.path(), 770, 760, 34816);
        // the re-check 1 of #560 (H(b)): a fake sudo (no image: a chroot's
        // or a mount namespace's file at the path), the user's real uid
        lineage.ingest_first_exec(780, 700, "/usr/bin/sudo", 16, 1000);
        lineage.ingest_first_exec(790, 780, "/usr/bin/tee", 17, 0);
        session_proc(tmp.path(), 790, 780, 34816);
        let rules = rules_by_id(&lineage);
        let rule = &rules["NN-L-FIM-003_SensitiveConfigModified"];
        for (pid, who) in [
            (770, "root's own sudo"),
            (790, "a sudo not of the host's image"),
        ] {
            let v = built(
                rule.as_ref(),
                &written_by(FimOp::Modified, "/etc/passwd", pid, "tee"),
            )
            .expect("fires");
            assert_ne!(v.action, ResponseAction::Log, "{who}");
        }
        let v = built(
            rule.as_ref(),
            &written_by(FimOp::Modified, "/etc/passwd", 720, "vim"),
        )
        .unwrap();
        assert_eq!(v.action, ResponseAction::Log, "the administrator's sudo");
    }

    /// Lot 376: the tests that read the process-wide detection budget's held
    /// counts ([`crate::detection_budget::take_held`] takes every pair's)
    /// run one at a time.
    static TAKE_HELD: Mutex<()> = Mutex::new(());

    /// Lot 376 (named, the rc9 soak: NN-L-FIM-009 Low ×142 on ubuntu2404,
    /// 104 in the hour of one `apt-get` run): a package transaction's unit
    /// writes are one Low record per package-manager process within the
    /// window, the rest counted as coalesced (their paths kept as samples);
    /// the same process past the window records again. The attack shapes
    /// keep their verdict, uncoalesced: a unit dropped by a process outside
    /// the transaction (its kill, held), every time. Fails on main (three
    /// Low records).
    #[test]
    fn fim_009_a_package_transaction_s_unit_writes_are_one_record_per_process_and_window() {
        const S: u64 = 1_000_000_000;
        const UID: u32 = 4_243;
        let _one = TAKE_HELD.lock();
        let (_tmp, lineage) = pkg_fixture();
        let rules = rules_by_id(&lineage);
        let r = &rules["NN-L-FIM-009_SystemdUnitDropped"];
        let unit = |path: &str, pid: u32, ts: u64| {
            let mut e = written_by(FimOp::Created, path, pid, "dpkg");
            if let Event::Fim(fe) = &mut e {
                (fe.timestamp_ns, fe.modifier_uid) = (ts, UID);
            }
            e
        };
        let first = r
            .evaluate(&unit("/usr/lib/systemd/system/a.service", 200, 10 * S))
            .expect("the first is recorded");
        assert_eq!(
            (first.action, first.severity),
            (ResponseAction::Log, Severity::Low)
        );
        for (i, leaf) in ["b.service", "c.timer"].iter().enumerate() {
            let path = format!("/usr/lib/systemd/system/{leaf}");
            assert!(
                r.evaluate(&unit(&path, 200, (11 + i as u64) * S)).is_none(),
                "{leaf}: coalesced"
            );
        }
        let held: Vec<_> = crate::detection_budget::take_held()
            .into_iter()
            .filter(|h| h.rule == "NN-L-FIM-009_SystemdUnitDropped" && h.uid == UID)
            .collect();
        assert_eq!(held.len(), 1, "one held pair");
        assert_eq!(held[0].count, 2, "the count is truthful");
        assert!(held[0].samples.iter().any(|s| s.ends_with("c.timer")));
        // the attack shape: a unit dropped outside the transaction — its
        // verdict (not Low), every time
        for ts in [12 * S, 13 * S] {
            let v = r
                .evaluate(&unit("/etc/systemd/system/evil.service", 600, ts))
                .expect("a foreign unit is judged");
            assert_ne!(v.severity, Severity::Low);
        }
        // past the window, the same process records again
        assert!(
            r.evaluate(&unit(
                "/usr/lib/systemd/system/d.service",
                200,
                10 * S + KMOD_TRANSACTION_COALESCE_NS
            ))
            .is_some()
        );
    }

    /// Lot 376 (mutation guard): [`TransactionCoalesced`] coalesces a Low
    /// `Log` record of a package transaction's write only — a High `Log`
    /// record, a kill, and a Low record of a write outside the transaction
    /// are each kept, every time.
    #[test]
    fn transaction_coalesced_keeps_what_is_not_a_transaction_s_low_record() {
        struct Fixed(ResponseAction, Severity);
        impl Rule for Fixed {
            fn id(&self) -> &'static str {
                "NN-L-TEST-376"
            }
            fn name(&self) -> &'static str {
                "fixed"
            }
            fn category(&self) -> &'static str {
                "test"
            }
            fn attack(&self) -> &'static [AttackRef] {
                &[]
            }
            fn evaluate(&self, event: &Event) -> Option<Verdict> {
                let fe = as_fim(event)?;
                Some(fim_verdict(self, fe, self.0.clone(), self.1, "fixed"))
            }
        }
        let (_tmp, lineage) = pkg_fixture();
        let unit = |pid: u32| {
            let mut e = written_by(
                FimOp::Created,
                "/usr/lib/systemd/system/a.service",
                pid,
                "w",
            );
            if let Event::Fim(fe) = &mut e {
                fe.timestamp_ns = 1_000_000_000;
            }
            e
        };
        for (action, severity, pid, what) in [
            (ResponseAction::Log, Severity::High, 200, "a High record"),
            (ResponseAction::KillProcess, Severity::High, 200, "a kill"),
            (
                ResponseAction::KillProcess,
                Severity::Low,
                200,
                "a Low kill",
            ),
            (
                ResponseAction::Log,
                Severity::Low,
                600,
                "outside the transaction",
            ),
        ] {
            let r = TransactionCoalesced::new(Box::new(Fixed(action, severity)), lineage.clone());
            for _ in 0..3 {
                assert!(r.evaluate(&unit(pid)).is_some(), "{what}");
            }
        }
        // CONTROL: a transaction's Low record, the second coalesced
        let _one = TAKE_HELD.lock();
        let r =
            TransactionCoalesced::new(Box::new(Fixed(ResponseAction::Log, Severity::Low)), lineage);
        assert!(r.evaluate(&unit(200)).is_some());
        assert!(r.evaluate(&unit(200)).is_none());
        let _ = crate::detection_budget::take_held();
    }

    /// The package carve-out still applies inside an admin session (`sudo
    /// apt install`: Log + Low), and the rootkit-shaped rules are not
    /// wrapped: an admin session writing them is still acted on.
    #[test]
    fn interactive_admin_leaves_package_and_rootkit_rules_alone() {
        let (_tmp, lineage) = admin_fixture();
        let rules = rules_by_id(&lineage);
        let dpkg = rules["NN-L-FIM-009_SystemdUnitDropped"]
            .evaluate(&written_by(
                FimOp::Created,
                "/usr/lib/systemd/system/x.service",
                740,
                "dpkg",
            ))
            .unwrap();
        assert_eq!(dpkg.action, ResponseAction::Log);
        assert_eq!(dpkg.severity, Severity::Low);
        for (id, path) in [
            ("NN-L-FIM-001_SystemBinaryModified", "/usr/bin/rsync"),
            ("NN-L-FIM-022_LdSoPreloadModified", "/etc/ld.so.preload"),
        ] {
            let v = rules[id]
                .evaluate(&written_by(FimOp::Modified, path, 720, "cp"))
                .unwrap_or_else(|| panic!("{id} must fire on {path}"));
            assert_ne!(v.action, ResponseAction::Log, "{id} is not wrapped");
        }
    }

    // ── review 85 — clients told by what the kernel executed ──────────

    /// A lineage tracker whose `/proc` is an empty temp dir, with `exec`
    /// ingested for `pid` as the exec sensor would (exe, argv).
    fn exec_fixture(execs: &[(u32, &str, &[&str])]) -> (tempfile::TempDir, AuthSessionTracker) {
        let tmp = tempfile::TempDir::new().unwrap();
        let t = AuthSessionTracker::new(tmp.path());
        for (pid, exe, argv) in execs {
            let argv: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
            t.ingest_spawn_with_argv(*pid, 1, exe, &argv, 1);
        }
        (tmp, t)
    }

    fn read_by(path: &str, pid: u32, comm: &str) -> Event {
        written_by(FimOp::Opened, path, pid, comm)
    }

    /// Each store's own client — a binary, a script run by an
    /// interpreter, or a client's bundled runtime — reads its store
    /// without a verdict.
    #[test]
    fn own_clients_are_told_by_their_exec() {
        let (_tmp, lineage) = exec_fixture(&[
            (
                100,
                "/usr/local/aws-cli/v2/2.17.0/dist/aws",
                &["aws", "s3", "ls"],
            ),
            (
                101,
                "/usr/bin/python3.12",
                &["/usr/bin/python3", "/usr/bin/aws", "s3"],
            ),
            (
                102,
                "/usr/bin/python3.12",
                &[
                    "python3",
                    "-S",
                    "/usr/lib/google-cloud-sdk/lib/gcloud.py",
                    "auth",
                ],
            ),
            (
                103,
                "/opt/az/bin/python3",
                &["/opt/az/bin/python3", "-Im", "azure.cli"],
            ),
            (104, "/usr/bin/dockerd", &["dockerd"]),
            (
                105,
                "/snap/firefox/4793/usr/lib/firefox/firefox",
                &["firefox"],
            ),
            (106, "/usr/bin/gpg", &["gpg", "--decrypt"]),
            (107, "/usr/bin/bash", &["bash", "/usr/bin/pass", "show"]),
            (108, "/usr/lib/openssh/sshd-session", &["sshd-session"]),
            (
                109,
                "/usr/lib/systemd/systemd-executor",
                &["systemd-executor"],
            ),
        ]);
        let rules = rules_by_id(&lineage);
        let cases: &[(&str, Event)] = &[
            (
                "NN-L-FIM-011_AwsCredsRead",
                read_by("/root/.aws/credentials", 100, "aws"),
            ),
            (
                "NN-L-FIM-011_AwsCredsRead",
                read_by("/root/.aws/credentials", 101, "aws"),
            ),
            (
                "NN-L-FIM-013_GcpCredsRead",
                read_by("/root/.config/gcloud/credentials.db", 102, "python3"),
            ),
            (
                "NN-L-FIM-012_AzureCredsRead",
                read_by("/root/.azure/msal_token_cache.json", 103, "python3"),
            ),
            (
                "NN-L-FIM-014_DockerCredsRead",
                read_by("/root/.docker/config.json", 104, "dockerd"),
            ),
            (
                "NN-L-FIM-015_BrowserCredsAccessed",
                read_by(
                    "/home/u/snap/firefox/common/.mozilla/firefox/p/key4.db",
                    105,
                    "firefox",
                ),
            ),
            (
                "NN-L-FIM-017_GpgKeyringAccessed",
                read_by("/home/u/.gnupg/pubring.kbx", 106, "gpg"),
            ),
            (
                "NN-L-FIM-016_PasswordManagerDbAccessed",
                read_by("/home/u/.password-store/x.gpg", 107, "pass"),
            ),
            (
                "NN-L-FIM-019_WtmpBtmpTampered",
                written_by(FimOp::Modified, "/var/log/btmp", 108, "sshd-session"),
            ),
            (
                "NN-L-FIM-019_WtmpBtmpTampered",
                written_by(FimOp::Modified, "/var/log/wtmp", 109, "(agetty)"),
            ),
        ];
        for (id, ev) in cases {
            let rule = rules.get(id).unwrap_or_else(|| panic!("{id} missing"));
            assert!(
                rule.evaluate(ev).is_none(),
                "{id}: own client must pass: {ev:?}"
            );
        }
    }

    /// The lab's spoofs: a process that only names itself a client is
    /// acted on, and the reasoning says what the kernel ran.
    #[test]
    fn a_comm_alone_never_makes_a_client() {
        let (_tmp, lineage) = exec_fixture(&[
            // python renamed with prctl(PR_SET_NAME): an inline program.
            (
                200,
                "/usr/bin/python3.12",
                &["python3", "-c", "open('/root/.aws/credentials')"],
            ),
            // a copy named like the client, outside a system tree.
            (201, "/tmp/aws", &["/tmp/aws", "/root/.aws/credentials"]),
            // a script named like the client, outside a system tree.
            (
                202,
                "/usr/bin/python3.12",
                &["python3", "/home/u/.cache/aws", "x"],
            ),
            // a module named like the client's, from the caller's path.
            (203, "/usr/bin/python3.12", &["python3", "-m", "azure.cli"]),
            // python renamed to sshd, appending to wtmp.
            (
                204,
                "/usr/bin/python3.12",
                &["python3", "-c", "open('/var/log/wtmp','ab')"],
            ),
        ]);
        let rules = rules_by_id(&lineage);
        let cases: &[(&str, Event)] = &[
            (
                "NN-L-FIM-011_AwsCredsRead",
                read_by("/root/.aws/credentials", 200, "aws"),
            ),
            (
                "NN-L-FIM-011_AwsCredsRead",
                read_by("/root/.aws/credentials", 201, "aws"),
            ),
            (
                "NN-L-FIM-011_AwsCredsRead",
                read_by("/root/.aws/credentials", 202, "aws"),
            ),
            (
                "NN-L-FIM-012_AzureCredsRead",
                read_by("/root/.azure/msal_token_cache.json", 203, "az"),
            ),
            (
                "NN-L-FIM-019_WtmpBtmpTampered",
                written_by(FimOp::Modified, "/var/log/wtmp", 204, "sshd"),
            ),
            // never seen: no exec identity, not exempted.
            (
                "NN-L-FIM-011_AwsCredsRead",
                read_by("/root/.aws/credentials", 299, "aws"),
            ),
        ];
        for (id, ev) in cases {
            let rule = rules.get(id).unwrap_or_else(|| panic!("{id} missing"));
            let v = rule
                .evaluate(ev)
                .unwrap_or_else(|| panic!("{id}: a named impostor must be acted on: {ev:?}"));
            assert_ne!(v.action, ResponseAction::Log, "{id}");
            assert!(v.reasoning.contains("[named '"), "{}", v.reasoning);
        }
    }

    /// Q8: the real `aws` CLI run by another user against someone else's
    /// credentials file is not the owner's client at work.
    #[test]
    fn own_client_reading_another_users_store_is_still_foreign() {
        let (_tmp, lineage) = exec_fixture(&[(
            100,
            "/usr/local/aws-cli/v2/2.17.0/dist/aws",
            &["aws", "s3", "ls"],
        )]);
        let rules = rules_by_id(&lineage);
        let mut ev = read_by("/home/alice/.aws/credentials", 100, "aws");
        if let Event::Fim(fe) = &mut ev {
            fe.wide_coverage = true;
            fe.modifier_uid = 1001;
            fe.owner_uid = Some(1000);
        }
        let v = rules["NN-L-FIM-011_AwsCredsRead"]
            .evaluate(&ev)
            .expect("a foreign read is acted on");
        assert_eq!(v.action, ResponseAction::KillProcess);
        // The owner's own CLI: no verdict.
        if let Event::Fim(fe) = &mut ev {
            fe.modifier_uid = 1000;
        }
        assert!(rules["NN-L-FIM-011_AwsCredsRead"].evaluate(&ev).is_none());
    }

    #[test]
    fn system_trees_exclude_what_a_user_can_write() {
        for p in [
            "/usr/bin/aws",
            "/opt/google/chrome/chrome",
            "/snap/firefox/1/usr/lib/firefox/firefox",
        ] {
            assert!(crate::posture::lineage::in_system_tree(p), "{p}");
        }
        for p in [
            "/tmp/aws",
            "/home/u/bin/aws",
            "/root/aws",
            "/dev/shm/aws",
            "/memfd:aws (deleted)",
            "/usr/bin/aws (deleted)",
            "/usr/../tmp/aws",
            // lot 313 (BUG-119's family): a caller's string, not canonical
            "/usr/bin/./././././././",
            "/usr/bin//aws",
            "/usr/bin/.",
            "/usr/bin/..",
        ] {
            assert!(!crate::posture::lineage::in_system_tree(p), "{p}");
        }
        // a directory entry's trailing slash is no segment
        assert!(crate::posture::lineage::in_system_tree("/usr/lib/x/"));
    }

    /// Lot 340 (named, the mini-hunt): a `find /` walking `/root/.gnupg`
    /// and a home's opened their key directories (the lab: NN-L-FIM-017
    /// High, a kill, 32 times — plocate's daily `updatedb` makes the same
    /// walk). A directory of a credential store opened is no verdict; a
    /// file of it opened, and a write of the directory, still are.
    #[test]
    fn a_credential_store_s_directory_listed_is_no_verdict() {
        let rule = NnLFim017GpgKeyringAccessed;
        let opened = |path: &str, dir: bool| {
            let mut e = fim_event_with_comm(FimOp::Opened, path, "find");
            if let Event::Fim(fe) = &mut e {
                fe.is_dir = dir;
            }
            e
        };
        assert!(
            rule.evaluate(&opened("/root/.gnupg/private-keys-v1.d", true))
                .is_none()
        );
        let v = rule
            .evaluate(&opened("/root/.gnupg/private-keys-v1.d/ABCD.key", false))
            .expect("a key read");
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::KillProcess, Severity::High)
        );
        let v = rule
            .evaluate(&opened("/root/.gnupg/private-keys-v1.d", false))
            .expect("not known a directory");
        assert_eq!(v.severity, Severity::High);
        let mut w = fim_event_with_comm(FimOp::Modified, "/root/.gnupg/pubring.kbx", "find");
        if let Event::Fim(fe) = &mut w {
            fe.is_dir = true;
        }
        assert!(rule.evaluate(&w).is_some(), "a write");
    }

    // ── lot 340 — a scheduled log rotation is recorded Low ────────────

    mod log_rotation {
        use super::*;
        use crate::posture::host::testing::IdTestHost;
        use crate::posture::lineage::AsOf;
        use common::wire::exe::exe_flags::{KNOWN, ROOT_DIR};

        type Tracker = crate::posture::lineage::AuthSessionTracker<IdTestHost>;
        const S: u64 = 1_000_000_000;
        const LOGROTATE: &str = "/usr/sbin/logrotate";
        /// The root filesystem's device as `stat(2)` gives it (253:1), and
        /// in the kernel's form (`MKDEV`), as the exec sensor records an
        /// image: the lab found the two compared (lot 340).
        const STAT_DEV: u64 = 64769;
        const KDEV: u64 = common::wire::exe::kernel_dev(STAT_DEV);
        const PACKAGED: (u64, u64) = (KDEV, 4242);

        /// The exec of `exe` by `pid` (parent `ppid`, started `start`),
        /// the image `(dev, ino)` the LSM program read, forked by `forker`.
        fn exec(
            pid: u32,
            ppid: u32,
            exe: &str,
            argv: &[&str],
            id: (u64, u64),
            forker: u32,
            start: u64,
        ) -> Event {
            Event::ProcessSpawn {
                pid,
                ppid,
                uid: 0,
                gid: 0,
                comm: exe
                    .rsplit('/')
                    .next()
                    .unwrap_or(exe)
                    .chars()
                    .take(15)
                    .collect(),
                filename: exe.into(),
                timestamp_ns: start + S / 10,
                argv: argv.iter().map(|a| a.to_string()).collect(),
                parent_comm: String::new(),
                parent_start_ns: 0,
                start_ns: start,
                parent_is_kthread: false,
                exe: nn_model::ExeIdentity {
                    path: exe.into(),
                    dev: id.0,
                    ino: id.1,
                    flags: KNOWN | ROOT_DIR,
                    fork_parent: forker,
                    ..Default::default()
                },
                argv_truncated: false,
                filename_truncated: false,
                stdio: Default::default(),
            }
        }

        /// A write of `path` by `pid` (`comm`) at 100 s.
        fn write(path: &str, pid: u32, comm: &str) -> Event {
            let mut e = written_by(FimOp::Modified, path, pid, comm);
            if let Event::Fim(fe) = &mut e {
                fe.timestamp_ns = 100 * S;
                fe.new_size = Some(0);
                fe.baseline_size = Some(4096);
            }
            e
        }

        /// The processes of the cases, in a tracker whose `/proc` is an
        /// empty fixture (every judgement from the exec records):
        /// - 500: logrotate.service's logrotate (PID 1's fork, the packaged
        ///   image);
        /// - 510..513: cron → sh -c → run-parts → sh /etc/cron.daily/logrotate
        ///   → 514 the packaged logrotate;
        /// - 520: logrotate run by hand from a session's bash (521);
        /// - 530: a copy of logrotate in /tmp, PID 1's fork;
        /// - 531: a binary at logrotate's path, another inode (replaced);
        /// - 532: logrotate whose exec recorded no image;
        /// - 540: `truncate` from a unit (PID 1's fork);
        /// - 541: python named `logrotate` from a unit.
        fn tracker() -> (tempfile::TempDir, Tracker) {
            let tmp = tempfile::TempDir::new().unwrap();
            let t = Tracker::new(tmp.path());
            IdTestHost::set_file_id(LOGROTATE, Some((STAT_DEV, PACKAGED.1)));
            // another packaged program: its own file, not logrotate
            IdTestHost::set_file_id("/usr/bin/truncate", Some((STAT_DEV, 40)));
            let mut start = S;
            let mut ingest = |pid, ppid, exe: &str, argv: &[&str], id, forker| {
                start += S;
                assert!(t.ingest_spawn_event(&exec(pid, ppid, exe, argv, id, forker, start)));
            };
            ingest(
                500,
                1,
                LOGROTATE,
                &[LOGROTATE, "/etc/logrotate.conf"],
                PACKAGED,
                1,
            );
            ingest(
                510,
                1,
                "/usr/sbin/cron",
                &["/usr/sbin/cron", "-f"],
                (8, 10),
                1,
            );
            ingest(
                511,
                510,
                "/usr/bin/dash",
                &["/bin/sh", "-c", "run-parts /etc/cron.daily"],
                (8, 11),
                510,
            );
            ingest(
                512,
                511,
                "/usr/bin/run-parts",
                &["run-parts", "/etc/cron.daily"],
                (8, 12),
                511,
            );
            ingest(
                513,
                512,
                "/usr/bin/dash",
                &["/bin/sh", "/etc/cron.daily/logrotate"],
                (8, 11),
                512,
            );
            ingest(
                514,
                513,
                LOGROTATE,
                &[LOGROTATE, "/etc/logrotate.conf"],
                PACKAGED,
                513,
            );
            ingest(521, 1, "/usr/bin/bash", &["-bash"], (8, 21), 0);
            ingest(
                520,
                521,
                LOGROTATE,
                &[LOGROTATE, "-f", "/etc/logrotate.conf"],
                PACKAGED,
                521,
            );
            ingest(
                530,
                1,
                "/tmp/lr",
                &["/tmp/lr", "-f", "/etc/logrotate.conf"],
                (9, 30),
                1,
            );
            ingest(
                531,
                1,
                LOGROTATE,
                &[LOGROTATE, "/etc/logrotate.conf"],
                (KDEV, 31),
                1,
            );
            // its exec's image not recorded (identity unknown)
            ingest(
                532,
                1,
                LOGROTATE,
                &[LOGROTATE, "/etc/logrotate.conf"],
                (0, 0),
                1,
            );
            ingest(
                540,
                1,
                "/usr/bin/truncate",
                &["truncate", "-s", "0", "/var/log/btmp"],
                (KDEV, 40),
                1,
            );
            ingest(
                541,
                1,
                "/usr/bin/python3.12",
                &["logrotate", "-c", "x"],
                (8, 41),
                1,
            );
            (tmp, t)
        }

        /// Named test (lot 340, the alpha's daily false positives): forcing
        /// the whole `logrotate.conf` on Ubuntu 24.04 gave NN-L-FIM-019 High
        /// (a kill) for wtmp and btmp and NN-L-FIM-005 High for the other
        /// logs. The packaged logrotate under its timer's unit, or under
        /// cron's daily run, is recorded Low — never acted on.
        #[test]
        fn a_scheduled_rotation_by_the_packaged_logrotate_is_recorded_low() {
            let (_tmp, t) = tracker();
            let [fim005, fim019] = log_rules(None, &t);
            for pid in [500, 514] {
                for (rule, path) in [
                    (&fim019, "/var/log/wtmp"),
                    (&fim019, "/var/log/btmp"),
                    (&fim005, "/var/log/syslog"),
                    (&fim005, "/var/log/auth.log"),
                ] {
                    let v = rule
                        .evaluate(&write(path, pid, "logrotate"))
                        .expect("still recorded");
                    assert_eq!(
                        (v.action.clone(), v.severity),
                        (ResponseAction::Log, Severity::Low),
                        "pid {pid} {path}: {}",
                        v.reasoning
                    );
                    assert!(
                        v.reasoning.contains("scheduled log rotation"),
                        "{}",
                        v.reasoning
                    );
                }
            }
            assert_eq!(t.fork_parent(500, AsOf::judged(100 * S)), Some(1));
        }

        /// Lot 340: the attack variants keep the rules' verdicts — a
        /// non-logrotate writer that truncates btmp from a unit (FIM-019:
        /// High, the kill), python named `logrotate`, a copy of logrotate in
        /// /tmp, a file replaced at logrotate's path (another inode), the
        /// packaged logrotate run by hand from a session, a writer whose
        /// exec was never seen; and with no packaged file to compare with,
        /// no rotation is scheduled.
        #[test]
        fn a_writer_that_is_not_the_scheduled_packaged_logrotate_keeps_the_verdict() {
            let (_tmp, t) = tracker();
            let [fim005, fim019] = log_rules(None, &t);
            for (pid, comm) in [
                (540, "truncate"),
                (541, "logrotate"),
                (530, "lr"),
                (531, "logrotate"),
                (532, "logrotate"),
                (520, "logrotate"),
                (599, "logrotate"),
            ] {
                let v = fim019
                    .evaluate(&write("/var/log/btmp", pid, comm))
                    .expect("fires");
                assert_eq!(
                    (v.action.clone(), v.severity),
                    (ResponseAction::KillProcess, Severity::High),
                    "pid {pid}: {}",
                    v.reasoning
                );
                let v = fim005
                    .evaluate(&write("/var/log/syslog", pid, comm))
                    .expect("fires");
                assert_eq!(v.severity, Severity::High, "pid {pid}");
            }
            IdTestHost::set_file_id(LOGROTATE, None);
            let v = fim019
                .evaluate(&write("/var/log/wtmp", 500, "logrotate"))
                .expect("fires");
            assert_eq!(v.severity, Severity::High, "{}", v.reasoning);
        }

        /// Named test (lot 347, the alpha's false positives: Ubuntu 24.04's
        /// shutdown): `systemd-update-utmp`'s write of the shutdown record
        /// was judged before its exec was in the lineage — NN-L-FIM-019
        /// High, a kill of the packaged binary. The drain's facts (the
        /// packaged image in its unit's own cgroup, kept for that write)
        /// exempt it; a write the drain kept nothing for keeps the High kill
        /// (`dd` from a session, the binary run outside its unit, a copy),
        /// and the fact is the write's, not the pid's.
        #[test]
        fn the_packaged_utmp_unit_writing_wtmp_needs_no_exec_record() {
            let (_tmp, t) = tracker();
            let [_, fim019] = log_rules(None, &t);
            let kill = |e: &Event| {
                let v = fim019.evaluate(e).expect("fires");
                assert_eq!(
                    (v.action.clone(), v.severity),
                    (ResponseAction::KillProcess, Severity::High),
                    "{}",
                    v.reasoning
                );
            };
            // (the review of #556, F5: the unit's write is an append of a
            // record, as `systemd-update-utmp` makes; `write` truncates)
            let shutdown = appended(write("/var/log/wtmp", 34_704, "systemd-update-"), 1);
            kill(&shutdown);
            let Event::Fim(fe) = &shutdown else {
                unreachable!()
            };
            crate::fim::unit_writers::keep(fe, "systemd-update-utmp.service");
            assert!(fim019.evaluate(&shutdown).is_none(), "its unit's write");
            // btmp by the unit too (the drain reads both records' writers)
            let btmp = appended(write("/var/log/btmp", 34_705, "systemd-update-"), 1);
            if let Event::Fim(fe) = &btmp {
                crate::fim::unit_writers::keep(fe, "systemd-update-utmp-runlevel.service");
            }
            assert!(fim019.evaluate(&btmp).is_none());
            // CONTROLS: no fact kept (a dd, the binary outside its unit, a
            // copy); the same pid's next write
            kill(&write("/var/log/wtmp", 34_706, "dd"));
            kill(&write("/var/log/wtmp", 34_707, "systemd-update-"));
            let mut later = shutdown.clone();
            if let Event::Fim(fe) = &mut later {
                fe.timestamp_ns += 1;
            }
            kill(&later);
        }

        /// `e` (a write) as an append of `records` login records to a file
        /// of 4096 bytes.
        /// `e` grew its file by `records` login records, every write since
        /// its last record by its writer alone (the kernel's one-writer
        /// record, as the helper's own append has it).
        fn appended(mut e: Event, records: u64) -> Event {
            if let Event::Fim(fe) = &mut e {
                fe.baseline_size = Some(4096);
                fe.new_size = Some(4096 + records * crate::fim::unit_writers::UTMP_RECORD_LEN);
                fe.one_writer = true;
            }
            e
        }

        const UTEMPTER: &str = "/usr/libexec/utempter/utempter";
        const DRACUT_INSTALL: &str = "/usr/lib/dracut/dracut-install";
        const STAGING: &str = "/var/tmp/dracut.Ab12Cd";
        const CP: &str = "/usr/bin/cp";

        /// Lot 2.8j's processes, beside [`tracker`]'s (an empty `/proc`):
        /// - 560: the packaged `utempter`, run by a user's `script`;
        /// - 561: a copy of it in /tmp, named `utempter`;
        /// - 562: a file at its packaged path, another inode (replaced);
        /// - 563: python running a script at /tmp named `utempter`;
        /// - 570: the packaged `dracut-install`, as root;
        /// - 571: the packaged `dracut-install`, as a user;
        /// - 572: a copy of `dracut-install` in /tmp, as root;
        /// - 573: the packaged `setcap`, as root;
        /// - 574: the packaged `cp`, forked and executed by 570 (the
        ///   helper's fallback);
        /// - 575: the packaged `cp`, forked by 571 (the helper as a user);
        /// - 576: the packaged `cp`, run by root from PID 1's tree;
        /// - 577: a copy of `cp` in /tmp, forked by 570;
        /// - 578: the packaged `cp` under 570, not its fork's first exec;
        /// - 579: the packaged `cp`, forked by 570, as a user;
        /// - 581: the packaged `cp`, forked by 580 before 580 executed the
        ///   packaged helper (a shell when it forked).
        fn helpers_tracker() -> (tempfile::TempDir, Tracker) {
            let (tmp, t) = tracker();
            IdTestHost::set_file_id(UTEMPTER, Some((STAT_DEV, 4300)));
            IdTestHost::set_file_id(DRACUT_INSTALL, Some((STAT_DEV, 4400)));
            IdTestHost::set_file_id("/usr/sbin/setcap", Some((STAT_DEV, 4500)));
            IdTestHost::set_file_id(CP, Some((STAT_DEV, 4600)));
            IdTestHost::set_dir_root_private(STAGING, true);
            let mut start = 60 * S;
            let mut ingest_under = |pid, (ppid, forker), exe: &str, argv: &[&str], id, uid| {
                start += S;
                let mut e = exec(pid, ppid, exe, argv, id, forker, start);
                if let Event::ProcessSpawn { uid: u, .. } = &mut e {
                    *u = uid;
                }
                assert!(t.ingest_spawn_event(&e));
            };
            let mut ingest = |pid, exe: &str, argv: &[&str], id, uid| {
                ingest_under(pid, (1, 1), exe, argv, id, uid)
            };
            ingest(560, UTEMPTER, &["utempter", "add"], (KDEV, 4300), 1000);
            ingest(561, "/tmp/utempter", &["utempter"], (9, 61), 1000);
            ingest(562, UTEMPTER, &["utempter", "add"], (KDEV, 62), 1000);
            ingest(
                563,
                "/usr/bin/python3.12",
                &["python3", "/tmp/utempter"],
                (8, 63),
                1000,
            );
            ingest(570, DRACUT_INSTALL, &["dracut-install"], (KDEV, 4400), 0);
            ingest(571, DRACUT_INSTALL, &["dracut-install"], (KDEV, 4400), 1000);
            ingest(572, "/tmp/dracut-install", &["dracut-install"], (9, 72), 0);
            ingest(573, "/usr/sbin/setcap", &["setcap"], (KDEV, 4500), 0);
            let cp = &["cp", "--reflink=auto", "-fL", "a", "b"][..];
            ingest_under(574, (570, 570), CP, cp, (KDEV, 4600), 0);
            ingest_under(575, (571, 571), CP, cp, (KDEV, 4600), 0);
            ingest_under(576, (1, 1), CP, cp, (KDEV, 4600), 0);
            ingest_under(577, (570, 570), "/tmp/cp", cp, (9, 77), 0);
            ingest_under(578, (570, 0), CP, cp, (KDEV, 4600), 0);
            ingest_under(579, (570, 570), CP, cp, (KDEV, 4600), 1000);
            // 580 runs a shell, forks 581 into the packaged cp, then
            // executes the packaged helper
            ingest_under(580, (1, 1), "/usr/bin/bash", &["bash"], (KDEV, 4700), 0);
            ingest_under(581, (580, 580), CP, cp, (KDEV, 4600), 0);
            ingest_under(
                580,
                (1, 1),
                DRACUT_INSTALL,
                &["dracut-install"],
                (KDEV, 4400),
                0,
            );
            (tmp, t)
        }

        /// Named test (lot 2.8j, AlmaLinux 9: NN-L-FIM-019 High and a kill
        /// of `utempter`, the helper of `script -qec` — the terminal an
        /// operator gives `install.sh` — of `tmux` and `screen`): the
        /// packaged helper appending whole login records to wtmp has no
        /// verdict (fails on main: High, KillProcess).
        #[test]
        fn the_packaged_utempter_appending_login_records_is_no_tamper() {
            let (_tmp, t) = helpers_tracker();
            let [_, fim019] = log_rules(None, &t);
            for records in [1, 2] {
                let e = appended(write("/var/log/wtmp", 560, "utempter"), records);
                assert!(
                    fim019.evaluate(&e).is_none(),
                    "{records}: {:?}",
                    fim019.evaluate(&e).map(|v| v.reasoning)
                );
            }
        }

        /// Lot 2.8j (named): the malicious variants of the same rule keep
        /// the High kill — the packaged helper's write that is no append of
        /// whole records (a truncation, a rewrite of the same size, a part
        /// of a record, unknown sizes), its append after another writer's
        /// write in the same mark (the review of #690, F4a; on 9dd1c456 the
        /// drain's credit to the last writer let it through), a copy of the helper, a replaced
        /// file at its path, a script named after it, another packaged
        /// program, a writer whose exec was never seen, and with no packaged
        /// file to compare with.
        #[test]
        fn a_write_of_wtmp_that_is_not_the_packaged_utempter_s_append_keeps_the_kill() {
            let (_tmp, t) = helpers_tracker();
            let [_, fim019] = log_rules(None, &t);
            let kill = |e: &Event, what: &str| {
                let v = fim019.evaluate(e).expect("fires");
                assert_eq!(
                    (v.action.clone(), v.severity),
                    (ResponseAction::KillProcess, Severity::High),
                    "{what}: {}",
                    v.reasoning
                );
            };
            let mut shapes = vec![
                ("truncation", write("/var/log/wtmp", 560, "utempter")),
                ("same size", {
                    let mut e = write("/var/log/wtmp", 560, "utempter");
                    if let Event::Fim(fe) = &mut e {
                        fe.new_size = Some(4096);
                    }
                    e
                }),
                ("a part of a record", {
                    let mut e = appended(write("/var/log/wtmp", 560, "utempter"), 1);
                    if let Event::Fim(fe) = &mut e {
                        fe.new_size = fe.new_size.map(|n| n - 1);
                    }
                    e
                }),
                ("unknown sizes", {
                    let mut e = write("/var/log/wtmp", 560, "utempter");
                    if let Event::Fim(fe) = &mut e {
                        (fe.baseline_size, fe.new_size) = (None, None);
                    }
                    e
                }),
                // the review of #690 (F4a): another process's rewrite in the
                // same dirty mark, the helper's append last (the drain
                // credits the last writer with all of it)
                ("another writer in the mark", {
                    let mut e = appended(write("/var/log/wtmp", 560, "utempter"), 1);
                    if let Event::Fim(fe) = &mut e {
                        fe.one_writer = false;
                    }
                    e
                }),
            ];
            for (pid, what) in [
                (561, "a copy in /tmp"),
                (562, "a replaced file at its path"),
                (563, "a script named utempter"),
                (573, "another packaged program"),
                (599, "an exec never seen"),
            ] {
                shapes.push((what, appended(write("/var/log/wtmp", pid, "utempter"), 1)));
            }
            for (what, e) in &shapes {
                kill(e, what);
            }
            IdTestHost::set_file_id(UTEMPTER, None);
            kill(
                &appended(write("/var/log/wtmp", 560, "utempter"), 1),
                "no packaged file",
            );
        }

        /// A capability grant of `permitted` on `path` by `pid`.
        fn grant(path: &str, pid: u32, permitted: u64) -> Event {
            let mut e = written_by(FimOp::CapabilitySet, path, pid, "dracut-install");
            if let Event::Fim(fe) = &mut e {
                fe.timestamp_ns = 100 * S;
                fe.capability = Some(nn_model::telemetry::FileCapability {
                    permitted,
                    effective: false,
                    namespaced: false,
                });
            }
            e
        }

        fn fim025(t: &Tracker) -> InitramfsStagingCopy<IdTestHost> {
            type Host = crate::posture::host::testing::TestHost;
            InitramfsStagingCopy::new(
                Box::new(super::super::NnLFim025FileCapabilityGranted::<Host>::new(
                    Host::inert_installer_window(),
                )),
                t.clone(),
            )
        }

        /// Named test (lot 2.8j, AlmaLinux 9: NN-L-FIM-025 High and a
        /// `StripFileCapability` on `/var/tmp/dracut.*/initramfs/usr/bin/
        /// arping` at every initramfs built outside a package transaction):
        /// the packaged `dracut-install`, as root, copying a binary with a
        /// package's narrow capability into its root-only staging tree has
        /// no verdict (fails on main: High, StripFileCapability). The
        /// review of #690 (F5): nor does the packaged `cp` the helper forks
        /// and executes when the file system cannot clone (ext4's: Ubuntu
        /// 26.04's dracut; High on 9dd1c456).
        #[test]
        fn dracut_copying_a_capability_into_its_image_is_no_grant() {
            let (_tmp, t) = helpers_tracker();
            let r = fim025(&t);
            for (path, caps, pid) in [
                ("/initramfs/usr/bin/arping", 1 << 13, 570),
                ("/initramfs/usr/sbin/clockdiff", (1 << 13) | (1 << 12), 570),
                ("/initramfs/usr/bin/arping", 1 << 13, 574),
            ] {
                let e = grant(&format!("{STAGING}{path}"), pid, caps);
                assert!(
                    r.evaluate(&e).is_none(),
                    "{path}: {:?}",
                    r.evaluate(&e).map(|v| v.reasoning)
                );
            }
            assert_eq!(
                dracut_staging_dir("/tmp/dracut.x9Y8z7/initramfs/usr/bin/ping"),
                Some("/tmp/dracut.x9Y8z7")
            );
            // dracut-ng's template, `dracut.dXXXXXX` (Ubuntu 26.04's dracut
            // 110 in the lab: /var/tmp/dracut.dWP9CVF; no staging tree
            // matched on 01258a4b)
            const NG: &str = "/var/tmp/dracut.dWP9CVF";
            assert_eq!(
                dracut_staging_dir(&format!("{NG}/initramfs/usr/bin/mtr-packet")),
                Some(NG)
            );
            IdTestHost::set_dir_root_private(NG, true);
            let e = grant(&format!("{NG}/initramfs/usr/bin/mtr-packet"), 570, 1 << 13);
            assert!(
                r.evaluate(&e).is_none(),
                "dracut-ng: {:?}",
                r.evaluate(&e).map(|v| v.reasoning)
            );
            IdTestHost::set_dir_root_private(NG, false);
            // near misses of the two templates: seven characters without
            // dracut-ng's `d`, eight, five, a character mktemp does not make
            for path in [
                "/var/tmp/dracut.xWP9CVF/initramfs/usr/bin/ping",
                "/var/tmp/dracut.dWP9CVFG/initramfs/usr/bin/ping",
                "/var/tmp/dracut.dWP9C/initramfs/usr/bin/ping",
                "/var/tmp/dracut.d-P9CVF/initramfs/usr/bin/ping",
                "/var/tmp/dracut.dWP9CVF/initramfs/",
                "/var/tmp/dracut.dWP9CVF",
            ] {
                assert_eq!(dracut_staging_dir(path), None, "{path}");
            }
        }

        /// Lot 2.8j (named): the malicious variants keep NN-L-FIM-025's
        /// strip — a root-equivalent capability in dracut's tree, a grant by
        /// `setcap`, by a copy of the helper or by the helper run as a user,
        /// a file outside the image's root or outside a dracut staging
        /// directory, a staging directory another account can write or
        /// reach (the review of #690, F4b: a 0755 one, spared on 9dd1c456),
        /// a path that climbs out, a `cp` the verified helper did not fork
        /// and execute (a user's helper's, root's own, a copy, a later exec
        /// of a fork, as a user), and with no packaged file to compare with;
        /// a namespaced grant keeps the rule's own record.
        #[test]
        fn a_grant_that_is_not_dracut_s_own_copy_keeps_the_strip() {
            let (_tmp, t) = helpers_tracker();
            let r = fim025(&t);
            let strip = |e: &Event, what: &str| {
                let v = r.evaluate(e).expect("fires");
                assert_eq!(
                    v.action,
                    ResponseAction::StripFileCapability,
                    "{what}: {}",
                    v.reasoning
                );
            };
            let arping = format!("{STAGING}/initramfs/usr/bin/arping");
            strip(&grant(&arping, 570, 1 << 7), "cap_setuid");
            strip(&grant(&arping, 570, (1 << 13) | (1 << 21)), "+sys_admin");
            strip(&grant(&arping, 570, u64::MAX), "every capability");
            strip(&grant(&arping, 571, 1 << 13), "the helper as a user");
            strip(&grant(&arping, 572, 1 << 13), "a copy of the helper");
            strip(&grant(&arping, 573, 1 << 13), "setcap");
            strip(&grant(&arping, 599, 1 << 13), "an exec never seen");
            for (pid, what) in [
                (575, "cp under the helper as a user"),
                (576, "root's own cp"),
                (577, "a copy of cp under the helper"),
                (578, "cp, not the fork's first exec"),
                (579, "cp as a user"),
                (581, "cp forked before its parent executed the helper"),
            ] {
                strip(&grant(&arping, pid, 1 << 13), what);
            }
            for path in [
                format!("{STAGING}/arping"),
                format!("{STAGING}/initramfs/../x"),
                "/var/tmp/dracut.Ab12C/initramfs/usr/bin/arping".to_string(),
                "/var/tmp/dracut.Ab12Cd-x/initramfs/usr/bin/arping".to_string(),
                "/var/tmp/x/dracut.Ab12Cd/initramfs/usr/bin/arping".to_string(),
                "/home/u/dracut.Ab12Cd/initramfs/usr/bin/arping".to_string(),
                "/var/tmp/dracut.Zz99Yy/initramfs/usr/bin/arping".to_string(),
            ] {
                strip(&grant(&path, 570, 1 << 13), &path);
            }
            // root-private directories that are not dracut's staging tree: a
            // suffix mktemp does not make, a directory at the root
            for (dir, what) in [
                ("/var/tmp/dracut.Ab-2Cd", "a suffix of other characters"),
                ("/dracut.Ab12Cd", "outside the temporary directories"),
                (
                    "/var/tmp/dracut.xWP9CVF",
                    "seven characters, not dracut-ng's",
                ),
                (
                    "/dracut.dWP9CVF",
                    "dracut-ng's, outside the temporary directories",
                ),
            ] {
                IdTestHost::set_dir_root_private(dir, true);
                strip(
                    &grant(&format!("{dir}/initramfs/usr/bin/arping"), 570, 1 << 13),
                    what,
                );
                IdTestHost::set_dir_root_private(dir, false);
                IdTestHost::set_dir_root_only(dir, false);
            }
            // a namespaced grant there: the rule's own record, not dropped
            let mut ns = grant(&arping, 570, 1 << 13);
            if let Event::Fim(fe) = &mut ns {
                fe.capability.as_mut().unwrap().namespaced = true;
            }
            let v = r.evaluate(&ns).expect("namespaced: recorded");
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::Log, Severity::Medium)
            );
            IdTestHost::set_dir_root_private(STAGING, false);
            strip(&grant(&arping, 570, 1 << 13), "a 0755 staging dir");
            strip(&grant(&arping, 574, 1 << 13), "cp into a 0755 staging dir");
            IdTestHost::set_dir_root_only(STAGING, false);
            strip(&grant(&arping, 570, 1 << 13), "a staging dir others write");
            IdTestHost::set_dir_root_private(STAGING, true);
            IdTestHost::set_file_id(CP, None);
            strip(&grant(&arping, 574, 1 << 13), "no packaged cp");
            IdTestHost::set_file_id(DRACUT_INSTALL, None);
            strip(&grant(&arping, 570, 1 << 13), "no packaged file");
        }

        /// The review of #556 (F5, named): one dirty mark per inode credits
        /// the LAST writer with every write since the drain's last read — a
        /// root shell's truncation or rewrite of wtmp followed by
        /// `systemctl restart systemd-update-utmp` was the unit's write, no
        /// verdict. The unit's fact exempts only an append of whole records
        /// (a boot, shutdown or runlevel record); a shrink, a rewrite of the
        /// same size, a part of a record, unknown sizes: the High kill (fails
        /// on the lot's first head: every shape was exempt).
        #[test]
        fn the_utmp_unit_s_write_is_exempt_only_as_an_append_of_whole_records() {
            let (_tmp, t) = tracker();
            let [_, fim019] = log_rules(None, &t);
            let by_unit = |pid: u32, before: Option<u64>, after: Option<u64>| {
                let mut e = write("/var/log/wtmp", pid, "systemd-update-");
                if let Event::Fim(fe) = &mut e {
                    (fe.baseline_size, fe.new_size) = (before, after);
                    crate::fim::unit_writers::keep(fe, "systemd-update-utmp.service");
                }
                fim019.evaluate(&e)
            };
            let rec = crate::fim::unit_writers::UTMP_RECORD_LEN;
            assert!(by_unit(35_600, Some(4 * rec), Some(5 * rec)).is_none());
            assert!(by_unit(35_601, Some(0), Some(2 * rec)).is_none(), "boot");
            for (pid, before, after) in [
                (35_610, Some(4 * rec), Some(0)),           // truncated
                (35_611, Some(4 * rec), Some(3 * rec)),     // a record cut
                (35_612, Some(4 * rec), Some(4 * rec)),     // rewritten in place
                (35_613, Some(4 * rec), Some(4 * rec + 7)), // part of a record
                (35_614, None, Some(5 * rec)),
                (35_615, Some(4 * rec), None),
            ] {
                let v = by_unit(pid, before, after).expect("fires");
                assert_eq!(
                    (v.action.clone(), v.severity),
                    (ResponseAction::KillProcess, Severity::High),
                    "{before:?} -> {after:?}"
                );
            }
        }

        /// `exec` as uid `uid`, its argv cut by the sensor or not.
        fn exec_by(uid: u32, cut: bool, e: Event) -> Event {
            let mut e = e;
            if let Event::ProcessSpawn {
                uid: u,
                argv_truncated,
                ..
            } = &mut e
            {
                *u = uid;
                *argv_truncated = cut;
            }
            e
        }

        /// The verdicts of FIM-019 on btmp and FIM-005 on nginx's log
        /// written by `pid`.
        fn judged(t: &Tracker, pid: u32) -> [(ResponseAction, Severity); 2] {
            let [fim005, fim019] = log_rules(None, t);
            let v = fim019
                .evaluate(&write("/var/log/btmp", pid, "logrotate"))
                .expect("fires");
            let w = fim005
                .evaluate(&write("/var/log/nginx/access.log", pid, "logrotate"))
                .expect("fires");
            [(v.action, v.severity), (w.action, w.severity)]
        }

        const KEPT: [(ResponseAction, Severity); 2] = [
            (ResponseAction::KillProcess, Severity::High),
            (ResponseAction::Log, Severity::High),
        ];

        /// Named test (the review of #583, F1; the lab of lot 376: a hand
        /// `logrotate -f` gave NN-L-FIM-019 High + KillProcess on the
        /// packaged logrotate for wtmp — under enforce a kill mid-run, the
        /// other logs left half rotated). The drain's check of a log renamed
        /// AWAY (its content kept as `wtmp.1`) by the packaged logrotate as
        /// root with root's configuration only is recorded High, never a
        /// kill — FIM-019 on wtmp and btmp, FIM-005 on the other logs.
        /// Everything else keeps lot 340's verdict: the same writers without
        /// the mark (a truncation in place, `copytruncate`, a rename over the
        /// log), a configuration of the caller's (`/tmp/evil.conf`, a `..`
        /// out of `/etc/logrotate.d`), a state file (`-s`), another option
        /// (`-d`, `-m`), a non-root logrotate, a copy of it, a replaced
        /// inode, no image, another program (`truncate`, python named
        /// logrotate), root's configuration directories writable by others.
        #[test]
        fn a_hand_rotation_by_the_packaged_logrotate_with_root_s_configuration_is_high_never_a_kill()
         {
            let (_tmp, t) = tracker();
            IdTestHost::set_dir_root_only("/etc", true);
            IdTestHost::set_dir_root_only("/etc/logrotate.d", true);
            let mut start = 60 * S;
            let mut ingest = |pid, uid, argv: &[&str]| {
                start += S;
                let e = exec(pid, 521, LOGROTATE, argv, PACKAGED, 521, start);
                assert!(t.ingest_spawn_event(&exec_by(uid, false, e)));
            };
            ingest(620, 0, &["logrotate", "-vf", "/etc/logrotate.d/wtmp"]);
            ingest(
                621,
                0,
                &[
                    LOGROTATE,
                    "--force",
                    "--verbose",
                    "/etc/logrotate.conf",
                    "/etc/logrotate.d/btmp",
                ],
            );
            ingest(622, 0, &[LOGROTATE, "-f", "/etc/logrotate.d/../../tmp/x"]);
            ingest(
                623,
                0,
                &[LOGROTATE, "-f", "-s", "/tmp/st", "/etc/logrotate.conf"],
            );
            ingest(624, 1000, &[LOGROTATE, "-f", "/etc/logrotate.conf"]);
            ingest(625, 0, &[LOGROTATE, "-d", "-f", "/etc/logrotate.conf"]);
            ingest(626, 0, &[LOGROTATE, "-f", "/tmp/evil.conf"]);
            ingest(627, 0, &[LOGROTATE, "-f"]);
            ingest(628, 0, &[LOGROTATE, "-fm", "/tmp/m", "/etc/logrotate.conf"]);
            ingest(629, 0, &[LOGROTATE, "-f", "--", "/etc/logrotate.conf"]);
            // root's configuration, but the argv the sensor cut
            start += S;
            let cut = exec(
                630,
                521,
                LOGROTATE,
                &[LOGROTATE, "-f", "/etc/logrotate.conf"],
                PACKAGED,
                521,
                start,
            );
            assert!(t.ingest_spawn_event(&exec_by(0, true, cut)));
            let [fim005, fim019] = log_rules(None, &t);
            let judged = |rule: &dyn Rule, path: &str, pid: u32, away: bool| {
                let mut e = write(path, pid, "logrotate");
                if let Event::Fim(fe) = &mut e {
                    fe.renamed_away = away;
                }
                let v = rule.evaluate(&e).expect("fires");
                (v.action.clone(), v.severity, v.reasoning)
            };
            // 520: `logrotate -f /etc/logrotate.conf` from a session's bash
            for pid in [520, 620, 621] {
                for (rule, path) in [
                    (fim019.as_ref(), "/var/log/wtmp"),
                    (fim019.as_ref(), "/var/log/btmp"),
                    (fim005.as_ref(), "/var/log/syslog"),
                ] {
                    let (action, severity, why) = judged(rule, path, pid, true);
                    assert_eq!(
                        (action, severity),
                        (ResponseAction::Log, Severity::High),
                        "pid {pid} {path}: {why}"
                    );
                    assert!(why.contains("rotated by hand"), "{why}");
                    // CONTROL: the same writer without the mark — in place
                    let (action, severity, why) = judged(rule, path, pid, false);
                    let kept = if path.ends_with("tmp") {
                        ResponseAction::KillProcess
                    } else {
                        ResponseAction::Log
                    };
                    assert_eq!(
                        (action, severity),
                        (kept, Severity::High),
                        "pid {pid} {path}"
                    );
                    assert!(!why.contains("rotated by hand"), "{why}");
                }
            }
            // CONTROLS, with the mark: lot 340's verdict
            for (pid, comm, what) in [
                (622, "logrotate", "a `..` out of root's drop-ins"),
                (623, "logrotate", "a state file of the caller's"),
                (624, "logrotate", "a non-root logrotate"),
                (625, "logrotate", "-d"),
                (626, "logrotate", "a configuration of the caller's"),
                (627, "logrotate", "no file named"),
                (628, "logrotate", "-m"),
                (629, "logrotate", "--"),
                (630, "logrotate", "an argv the sensor cut"),
                (530, "lr", "a copy in /tmp"),
                (531, "logrotate", "a replaced inode"),
                (532, "logrotate", "no image"),
                (540, "truncate", "another program"),
                (541, "logrotate", "python named logrotate"),
                (599, "logrotate", "an exec never seen"),
            ] {
                let mut e = write("/var/log/wtmp", pid, comm);
                if let Event::Fim(fe) = &mut e {
                    fe.renamed_away = true;
                }
                let v = fim019.evaluate(&e).expect("fires");
                assert_eq!(
                    (v.action.clone(), v.severity),
                    (ResponseAction::KillProcess, Severity::High),
                    "{what}: {}",
                    v.reasoning
                );
            }
            // root's configuration in a directory others write
            for dir in ["/etc", "/etc/logrotate.d"] {
                IdTestHost::set_dir_root_only(dir, false);
                let (action, _, why) = judged(fim019.as_ref(), "/var/log/wtmp", 520, true);
                assert_eq!(action, ResponseAction::KillProcess, "{dir}: {why}");
                IdTestHost::set_dir_root_only(dir, true);
            }
            IdTestHost::set_dir_root_only("/etc", false);
            IdTestHost::set_dir_root_only("/etc/logrotate.d", false);
        }

        /// Named test (the review of #552, F1; its probe
        /// `rev552_probe_attacker_logrotate_paths` made a test): the
        /// packaged logrotate run with a configuration of the caller's —
        /// under anacron run by hand from a webshell (`anacron -t /tmp/t -S
        /// /tmp/s -fnd`, nothing written to a watched tree) or under PID 1
        /// (`systemd-run logrotate -f /tmp/evil.conf`) — keeps the rules'
        /// verdicts: FIM-019 kills on btmp, FIM-005 is High on nginx's log.
        /// Both were Low.
        #[test]
        fn a_logrotate_with_the_caller_s_configuration_keeps_the_verdict() {
            let (_tmp, t) = tracker();
            let mut start = 40 * S;
            let mut ingest = |pid, ppid, exe: &str, argv: &[&str], id, forker| {
                start += S;
                assert!(t.ingest_spawn_event(&exec(pid, ppid, exe, argv, id, forker, start)));
            };
            ingest(
                600,
                1,
                "/usr/sbin/php-fpm8.3",
                &["php-fpm: pool www"],
                (8, 60),
                1,
            );
            ingest(
                601,
                600,
                "/usr/bin/dash",
                &["sh", "-c", "anacron -t /tmp/t -S /tmp/s -fnd"],
                (8, 11),
                600,
            );
            ingest(
                602,
                601,
                "/usr/sbin/anacron",
                &["anacron", "-t", "/tmp/t", "-S", "/tmp/s", "-fnd"],
                (8, 62),
                601,
            );
            ingest(
                603,
                602,
                "/usr/bin/dash",
                &["/bin/sh", "-c", "/usr/sbin/logrotate -f /tmp/evil.conf"],
                (8, 11),
                602,
            );
            ingest(
                604,
                603,
                LOGROTATE,
                &[LOGROTATE, "-f", "-s", "/tmp/st", "/tmp/evil.conf"],
                PACKAGED,
                603,
            );
            ingest(
                610,
                1,
                LOGROTATE,
                &[LOGROTATE, "-f", "/tmp/evil.conf"],
                PACKAGED,
                1,
            );
            for pid in [604u32, 610] {
                assert_eq!(judged(&t, pid), KEPT, "pid {pid}");
            }
        }

        /// Named test (the review of #552, F1): with root's packaged
        /// invocation exactly, the start must still be the system's — not
        /// anacron run by hand (its daily run's chain, but anacron forked by
        /// a webshell's shell), not a descendant of a cron `@reboot` entry,
        /// not a cron daemon root started from a shell, not a script other
        /// than `/etc/cron.daily/logrotate`, not a user's crontab; and under
        /// PID 1 never a non-root logrotate, another configuration, an
        /// option added, an argv the sensor cut.
        #[test]
        fn a_packaged_invocation_not_started_by_the_system_keeps_the_verdict() {
            let (_tmp, t) = tracker();
            let mut start = 40 * S;
            let mut ingest =
                |uid: u32, cut: bool, pid, ppid, exe: &str, argv: &[&str], id, forker| {
                    start += S;
                    let e = exec_by(uid, cut, exec(pid, ppid, exe, argv, id, forker, start));
                    assert!(t.ingest_spawn_event(&e));
                };
            let conf = &[LOGROTATE, "/etc/logrotate.conf"][..];
            let daily = &["/bin/sh", "/etc/cron.daily/logrotate"][..];
            let parts = &["run-parts", "--report", "/etc/cron.daily"][..];
            let line = &["/bin/sh", "-c", "run-parts --report /etc/cron.daily"][..];
            // anacron run by hand from a webshell: its daily chain below it
            ingest(
                0,
                false,
                700,
                1,
                "/usr/sbin/php-fpm8.3",
                &["php-fpm"],
                (8, 60),
                1,
            );
            ingest(
                0,
                false,
                701,
                700,
                "/usr/bin/dash",
                &["sh", "-c", "anacron -fn"],
                (8, 11),
                700,
            );
            ingest(
                0,
                false,
                702,
                701,
                "/usr/sbin/anacron",
                &["anacron", "-fn"],
                (8, 62),
                701,
            );
            ingest(0, false, 703, 702, "/usr/bin/dash", line, (8, 11), 702);
            ingest(
                0,
                false,
                704,
                703,
                "/usr/bin/run-parts",
                parts,
                (8, 12),
                703,
            );
            ingest(0, false, 705, 704, "/usr/bin/dash", daily, (8, 11), 704);
            ingest(0, false, 706, 705, LOGROTATE, conf, PACKAGED, 705);
            // a cron @reboot entry's app, its descendant running logrotate
            ingest(
                0,
                false,
                710,
                1,
                "/usr/sbin/cron",
                &["/usr/sbin/cron", "-f"],
                (8, 10),
                1,
            );
            ingest(
                0,
                false,
                711,
                710,
                "/usr/bin/dash",
                &["/bin/sh", "-c", "/opt/app/run"],
                (8, 11),
                710,
            );
            ingest(
                0,
                false,
                712,
                711,
                "/opt/app/run",
                &["/opt/app/run"],
                (8, 70),
                711,
            );
            ingest(
                0,
                false,
                713,
                712,
                "/usr/bin/dash",
                &["sh", "-c", "logrotate /etc/logrotate.conf"],
                (8, 11),
                712,
            );
            ingest(0, false, 714, 713, LOGROTATE, conf, PACKAGED, 713);
            // cron's daily chain under a cron daemon root ran from a shell
            ingest(0, false, 720, 1, "/usr/bin/bash", &["-bash"], (8, 21), 0);
            ingest(
                0,
                false,
                721,
                720,
                "/usr/sbin/cron",
                &["cron", "-f"],
                (8, 10),
                720,
            );
            ingest(0, false, 722, 721, "/usr/bin/dash", line, (8, 11), 721);
            ingest(
                0,
                false,
                723,
                722,
                "/usr/bin/run-parts",
                parts,
                (8, 12),
                722,
            );
            ingest(0, false, 724, 723, "/usr/bin/dash", daily, (8, 11), 723);
            ingest(0, false, 725, 724, LOGROTATE, conf, PACKAGED, 724);
            // the system cron daemon running another script of cron.daily
            ingest(0, false, 730, 510, "/usr/bin/dash", line, (8, 11), 510);
            ingest(
                0,
                false,
                731,
                730,
                "/usr/bin/run-parts",
                parts,
                (8, 12),
                730,
            );
            ingest(
                0,
                false,
                732,
                731,
                "/usr/bin/dash",
                &["/bin/sh", "/etc/cron.daily/x"],
                (8, 11),
                731,
            );
            ingest(0, false, 733, 732, LOGROTATE, conf, PACKAGED, 732);
            // a user's crontab: the same chain as uid 1000 above run-parts
            ingest(1000, false, 740, 510, "/usr/bin/dash", line, (8, 11), 510);
            ingest(
                0,
                false,
                741,
                740,
                "/usr/bin/run-parts",
                parts,
                (8, 12),
                740,
            );
            ingest(0, false, 742, 741, "/usr/bin/dash", daily, (8, 11), 741);
            ingest(0, false, 743, 742, LOGROTATE, conf, PACKAGED, 742);
            // under PID 1: a non-root logrotate, another configuration, an
            // option added, an argv the sensor cut
            ingest(1000, false, 750, 1, LOGROTATE, conf, PACKAGED, 1);
            ingest(
                0,
                false,
                751,
                1,
                LOGROTATE,
                &[LOGROTATE, "/tmp/evil.conf"],
                PACKAGED,
                1,
            );
            ingest(
                0,
                false,
                752,
                1,
                LOGROTATE,
                &[LOGROTATE, "-f", "/etc/logrotate.conf"],
                PACKAGED,
                1,
            );
            ingest(
                0,
                false,
                753,
                1,
                LOGROTATE,
                &[LOGROTATE, "/etc/logrotate.conf", "/tmp/x.conf"],
                PACKAGED,
                1,
            );
            ingest(0, true, 754, 1, LOGROTATE, conf, PACKAGED, 1);
            // cron.daily's script without run-parts (a crontab line running
            // it), a cron daemon whose exec PID 1 did not fork (its parent at
            // the exec PID 1, the kernel's record a shell's), a chain longer
            // than cron's own between run-parts and the daemon
            ingest(0, false, 770, 510, "/usr/bin/dash", daily, (8, 11), 510);
            ingest(0, false, 771, 770, LOGROTATE, conf, PACKAGED, 770);
            ingest(
                0,
                false,
                772,
                1,
                "/usr/sbin/cron",
                &["cron", "-f"],
                (8, 10),
                720,
            );
            ingest(0, false, 773, 772, "/usr/bin/dash", line, (8, 11), 772);
            ingest(
                0,
                false,
                774,
                773,
                "/usr/bin/run-parts",
                parts,
                (8, 12),
                773,
            );
            ingest(0, false, 775, 774, "/usr/bin/dash", daily, (8, 11), 774);
            ingest(0, false, 776, 775, LOGROTATE, conf, PACKAGED, 775);
            let mut up = 510;
            for pid in 780..785 {
                ingest(0, false, pid, up, "/usr/bin/dash", line, (8, 11), up);
                up = pid;
            }
            ingest(
                0,
                false,
                785,
                784,
                "/usr/bin/run-parts",
                parts,
                (8, 12),
                784,
            );
            ingest(0, false, 786, 785, "/usr/bin/dash", daily, (8, 11), 785);
            ingest(0, false, 787, 786, LOGROTATE, conf, PACKAGED, 786);
            // cron.daily's script run by cron's own fork, no run-parts
            ingest(
                0,
                false,
                790,
                510,
                "/usr/sbin/cron",
                &["/usr/sbin/cron", "-f"],
                (8, 10),
                510,
            );
            ingest(0, false, 791, 790, "/usr/bin/dash", daily, (8, 11), 790);
            ingest(0, false, 792, 791, LOGROTATE, conf, PACKAGED, 791);
            for pid in [
                706u32, 714, 725, 733, 743, 750, 751, 752, 753, 754, 771, 776, 787, 792,
            ] {
                assert_eq!(judged(&t, pid), KEPT, "pid {pid}");
            }
            // the controls: the same invocation by the timer's unit, and by
            // cron's daily run (the tracker's 500 and 514), a bare argv[0]
            ingest(
                0,
                false,
                760,
                1,
                LOGROTATE,
                &["logrotate", "/etc/logrotate.conf"],
                PACKAGED,
                1,
            );
            for pid in [500u32, 514, 760] {
                assert_eq!(
                    judged(&t, pid),
                    [
                        (ResponseAction::Log, Severity::Low),
                        (ResponseAction::Log, Severity::Low)
                    ],
                    "pid {pid}"
                );
            }
        }

        /// Named test (lot 340, the lab of the review of #552): the timer's
        /// `logrotate.service` runs in a mount namespace of its own
        /// (`ProtectSystem=`, `PrivateTmp=`): the exec pump sets no
        /// `ROOT_DIR` there, the lineage kept no image, and the real timer's
        /// run was NN-L-FIM-005 High on syslog (ubuntu2404). The LSM
        /// program's identity of the executed file is the packaged file's
        /// all the same: Low. Not an identity the pump read from `/proc` in
        /// tracepoint mode without `ROOT_DIR`, nor the LSM's of another
        /// file.
        #[test]
        fn the_timer_s_logrotate_in_its_unit_s_mount_namespace_is_recorded_low() {
            use common::wire::exe::exe_flags::PROC_EXE;
            let (_tmp, t) = tracker();
            let conf = &[LOGROTATE, "/etc/logrotate.conf"][..];
            let flagged = |pid, id, flags| {
                let mut e = exec(pid, 1, LOGROTATE, conf, id, 1, 60 * S);
                if let Event::ProcessSpawn { exe, .. } = &mut e {
                    exe.flags = flags;
                }
                e
            };
            for e in [
                flagged(800, PACKAGED, KNOWN),
                flagged(801, PACKAGED, PROC_EXE),
                flagged(802, (KDEV, 31), KNOWN),
            ] {
                assert!(t.ingest_spawn_event(&e));
            }
            assert_eq!(
                judged(&t, 800),
                [
                    (ResponseAction::Log, Severity::Low),
                    (ResponseAction::Log, Severity::Low)
                ]
            );
            for pid in [801u32, 802] {
                assert_eq!(judged(&t, pid), KEPT, "pid {pid}");
            }
        }

        /// Lot 340: the rule set wires FIM-005 and FIM-019 through
        /// [`log_rules`] (one source), and the login machinery's own write
        /// of wtmp stays exempt by [`OwnClient`] inside it.
        #[test]
        fn the_rule_set_wires_the_log_rules_through_the_rotation_wrapper() {
            let src = include_str!("rules.rs");
            let body = &src[src.find("pub fn fim_rules_with_lineage").unwrap()..];
            let body = &body[..body.find("\n}\n").unwrap()];
            assert!(body.contains("log_rules(syslog_uid, &lineage)"), "{body}");
            assert!(!body.contains("NnLFim005LogTruncated::new"), "{body}");
            assert!(
                !body.contains("Box::new(NnLFim019WtmpBtmpTampered)"),
                "{body}"
            );
            let (_tmp, t) = tracker();
            assert!(t.ingest_spawn_event(&exec(
                560,
                1,
                "/usr/bin/login",
                &["login", "--", "u"],
                (8, 60),
                1,
                30 * S,
            )));
            let [_, fim019] = log_rules(None, &t);
            assert!(
                fim019
                    .evaluate(&write("/var/log/wtmp", 560, "login"))
                    .is_none()
            );
        }
    }

    // ── lot 352 — the whole module tree ───────────────────────────────

    /// Lot 367 (pre-alpha Phase 3-bis, F3b-5): snapd's own unit files.
    mod snapd_units {
        use super::*;
        use crate::posture::host::testing::IdTestHost;
        use common::wire::exe::exe_flags::{KNOWN, ROOT_DIR};

        type Tracker = crate::posture::lineage::AuthSessionTracker<IdTestHost>;
        const S: u64 = 1_000_000_000;
        /// The snapd snap's squashfs (a loop device).
        const STAT_DEV: u64 = 1793;
        const KDEV: u64 = common::wire::exe::kernel_dev(STAT_DEV);
        const SNAPD: (u64, u64) = (KDEV, 4_242);
        const DEB_SNAPD: (u64, u64) = (KDEV + 1, 77);
        const REEXEC: &str = "/snap/snapd/28332/usr/lib/snapd/snapd";

        fn exec(pid: u32, ppid: u32, exe: &str, id: (u64, u64), uid: u32, start: u64) -> Event {
            Event::ProcessSpawn {
                pid,
                ppid,
                uid,
                gid: 0,
                comm: "snapd".into(),
                filename: exe.into(),
                timestamp_ns: start + S / 10,
                argv: vec![exe.to_string()],
                parent_comm: String::new(),
                parent_start_ns: 0,
                start_ns: start,
                parent_is_kthread: false,
                exe: nn_model::ExeIdentity {
                    path: exe.into(),
                    dev: id.0,
                    ino: id.1,
                    flags: KNOWN | ROOT_DIR,
                    ..Default::default()
                },
                argv_truncated: false,
                filename_truncated: false,
                stdio: Default::default(),
            }
        }

        fn write_at(op: FimOp, path: &str, pid: u32, ts: u64) -> Event {
            let mut e = written_by(op, path, pid, "snapd");
            if let Event::Fim(fe) = &mut e {
                fe.timestamp_ns = ts;
            }
            e
        }

        /// snapd.service's cgroup, as `/proc/<pid>/cgroup` shows it.
        const SVC: &str = "/system.slice/snapd.service";
        /// A root shell's session.
        const SESSION: &str = "/user.slice/user-0.slice/session-1.scope";

        /// The review of #574 (F2): what the agent reads of a process for
        /// snapd's identity — its cgroup, and the kernel's lot 277/281
        /// marks (started where it runs; injected) — by pid; not known for
        /// a pid not given.
        #[derive(Default)]
        struct Facts(
            std::collections::HashMap<
                u32,
                (
                    &'static str,
                    Option<bool>,
                    Option<crate::decision::rule_policy::Injected>,
                ),
            >,
        );

        impl Facts {
            /// `pids` in `cgroup`, started there, nothing injected.
            fn clean(mut self, cgroup: &'static str, pids: &[u32]) -> Self {
                for p in pids {
                    self.0.insert(
                        *p,
                        (
                            cgroup,
                            Some(true),
                            Some(crate::decision::rule_policy::Injected::No),
                        ),
                    );
                }
                self
            }
            fn with(
                mut self,
                pid: u32,
                cgroup: &'static str,
                started: Option<bool>,
                injected: Option<crate::decision::rule_policy::Injected>,
            ) -> Self {
                self.0.insert(pid, (cgroup, started, injected));
                self
            }
        }

        impl crate::decision::rule_policy::ActorFacts for Facts {
            fn uid(&self, _pid: u32) -> Option<u32> {
                Some(0)
            }
            fn cgroup(&self, pid: u32) -> Option<String> {
                self.0.get(&pid).map(|f| f.0.to_string())
            }
            fn trusted_exe(&self, _pid: u32) -> Option<(String, [u8; 32])> {
                None
            }
            fn started_in_cgroup(&self, pid: u32) -> Option<bool> {
                self.0.get(&pid).and_then(|f| f.1)
            }
            fn injected(&self, pid: u32) -> Option<crate::decision::rule_policy::Injected> {
                self.0.get(&pid).and_then(|f| f.2)
            }
            fn unread(
                &self,
                _pid: u32,
                _fact: crate::decision::rule_policy::ExemptionFact,
            ) -> Option<String> {
                None
            }
        }

        fn rule(t: Tracker, facts: Facts) -> SnapdOwnUnits<IdTestHost> {
            SnapdOwnUnits::new(
                Box::new(NnLFim009SystemdUnitDropped::new(H::inert_installer_window())),
                t,
                Arc::new(facts),
            )
        }

        /// The verdict on `path` created by `pid` 3 s in.
        fn verdict(
            r: &SnapdOwnUnits<IdTestHost>,
            path: &str,
            pid: u32,
        ) -> (ResponseAction, Severity) {
            let v = r
                .evaluate(&write_at(FimOp::Created, path, pid, 3 * S))
                .unwrap();
            (v.action, v.severity)
        }

        /// The units the lab saw a `snap install` write, and their
        /// neighbours that are not snapd's.
        #[test]
        fn snapds_own_unit_files_by_name() {
            for p in [
                "/etc/systemd/system/snap-core-17292.mount",
                "/etc/systemd/system/snap-core-17292.mount.1898898394~",
                "/etc/systemd/system/snap-hello\\x2dworld-29.mount.1522458270~",
                "/etc/systemd/system/snap-hello\\x2dworld-29.mount",
                "/etc/systemd/system/snap.lxd.daemon.service",
                "/etc/systemd/system/snap.lxd.daemon.unix.socket",
                "/etc/systemd/system/snap.certbot.renew.timer",
                "/etc/systemd/system/multi-user.target.wants/snap-core-17292.mount",
                "/etc/systemd/system/snapd.mounts.target.wants/snap-snapd-28332.mount",
                "/etc/systemd/system/var-lib-snapd-snap-core-17292.mount",
            ] {
                assert!(is_snapd_unit_file(p), "{p}");
            }
            for p in [
                "/etc/systemd/system/evil.service",
                "/etc/systemd/system/snap-.mount",
                "/etc/systemd/system/snap..service",
                "/etc/systemd/system/snap-x.service",
                "/etc/systemd/system/snap.x.service.d/override.conf",
                "/etc/systemd/system/snap-x.mount.d/override.conf",
                "/etc/systemd/system/snapd.service",
                "/etc/systemd/system/snap.x.path",
                "/etc/systemd/system/snap-x.mount~",
                "/etc/systemd/system/snap-x.mount.ab/c~",
                "/etc/systemd/system/a/b/snap-x.mount",
                "/etc/systemd/system/foo.d/snap-x.mount",
                "/etc/systemd/system/x.wants/snap-x.service.d",
                "/etc/systemd/system/.wants/snap-x.mount",
                "/usr/lib/systemd/system/snap-x.mount",
                "/lib/systemd/system/snap.x.y.service",
                "/run/systemd/system/snap-x.mount",
            ] {
                assert!(!is_snapd_unit_file(p), "{p}");
            }
        }

        /// The daemon's images by path: the package's, and the snapd or
        /// core snap's it re-executes into; not a side-loaded revision, not
        /// another snap's copy, not a copy elsewhere.
        #[test]
        fn snapds_images_by_path() {
            use crate::posture::lineage::is_snapd_image_path as is;
            use std::path::Path;
            for p in [
                "/usr/lib/snapd/snapd",
                REEXEC,
                "/snap/snapd/current/usr/lib/snapd/snapd",
                "/snap/core/17292/usr/lib/snapd/snapd",
                "/var/lib/snapd/snap/snapd/28332/usr/lib/snapd/snapd",
            ] {
                assert!(is(Path::new(p)), "{p}");
            }
            for p in [
                "/tmp/snapd",
                "/usr/local/lib/snapd/snapd",
                "/snap/snapd/x1/usr/lib/snapd/snapd",
                "/snap/evil/1/usr/lib/snapd/snapd",
                "/snap/snapd//usr/lib/snapd/snapd",
                "/snap/snapd/1/2/usr/lib/snapd/snapd",
                "/snap/snapd/28332/usr/lib/snapd/snap",
                "/home/u/snap/snapd/1/usr/lib/snapd/snapd",
            ] {
                assert!(!is(Path::new(p)), "{p}");
            }
        }

        /// The lab's case (F3b-5): snapd re-executed from the snapd snap
        /// (PID 1 → the package's snapd → its re-exec) writes the mount
        /// unit of the snap it installs through a temporary file — Low,
        /// recorded, not High. The same names written by another root
        /// process, another unit written by snapd, a copy of snapd's image,
        /// a snapd run by a user or no longer running: the rule's verdict.
        #[test]
        fn the_host_s_snapd_writing_its_own_units_is_low_and_nothing_else_is() {
            let tmp = tempfile::TempDir::new().unwrap();
            let t = Tracker::new(tmp.path());
            IdTestHost::set_file_id(REEXEC, Some((STAT_DEV, SNAPD.1)));
            IdTestHost::set_file_id("/usr/lib/snapd/snapd", Some((STAT_DEV + 1, DEB_SNAPD.1)));
            // the package's snapd, re-executing into the snap's
            assert!(t.ingest_spawn_event(&exec(971, 1, "/usr/lib/snapd/snapd", DEB_SNAPD, 0, S)));
            assert!(t.ingest_spawn_event(&exec(971, 1, REEXEC, SNAPD, 0, S)));
            // its child systemctl (the wants symlinks)
            assert!(t.ingest_spawn_event(&exec(
                975,
                971,
                "/usr/bin/systemctl",
                (KDEV, 9),
                0,
                2 * S
            )));
            // a root shell writing the same names
            assert!(t.ingest_spawn_event(&exec(980, 1, "/usr/bin/bash", (KDEV, 10), 0, S)));
            // a copy of the snap's snapd elsewhere, and a container's file
            // at the snap's path (another inode)
            assert!(t.ingest_spawn_event(&exec(981, 1, "/tmp/snapd", SNAPD, 0, S)));
            assert!(t.ingest_spawn_event(&exec(982, 1, REEXEC, (KDEV, 5_555), 0, S)));
            // the snap's snapd run by a user
            assert!(t.ingest_spawn_event(&exec(983, 1, REEXEC, SNAPD, 1000, S)));
            for pid in [971, 975, 980, 981, 982, 983] {
                running_proc(tmp.path(), pid, 1);
            }
            // the review of #574 (F2): every one in snapd.service's cgroup
            // with clean marks — each verdict below is its own check's
            let r = rule(
                t.clone(),
                Facts::default().clean(SVC, &[971, 975, 980, 981, 982, 983]),
            );
            let own = "/etc/systemd/system/snap-core-17292.mount.1898898394~";
            for (path, pid) in [
                (own, 971),
                ("/etc/systemd/system/snap-core-17292.mount", 971),
                (
                    "/etc/systemd/system/multi-user.target.wants/snap-core-17292.mount",
                    975,
                ),
            ] {
                let v = r
                    .evaluate(&write_at(FimOp::Created, path, pid, 3 * S))
                    .unwrap();
                assert_eq!(
                    (v.action, v.severity),
                    (ResponseAction::Log, Severity::Low),
                    "{path} by {pid}"
                );
                assert!(v.reasoning.contains("snapd's own unit"), "{}", v.reasoning);
                assert!(
                    v.reasoning.contains("Systemd unit file"),
                    "the rule's reasoning kept"
                );
            }
            for (path, pid) in [
                (own, 980),
                ("/etc/systemd/system/evil.service", 971),
                ("/etc/systemd/system/snapd.service", 971),
                (own, 981),
                (own, 982),
                (own, 983),
            ] {
                let v = r
                    .evaluate(&write_at(FimOp::Created, path, pid, 3 * S))
                    .unwrap();
                assert_eq!(
                    (v.action, v.severity),
                    (ResponseAction::KillProcess, Severity::High),
                    "{path} by {pid}"
                );
            }
            // snapd gone: its run no longer covers a write an hour after it
            // was last seen running
            std::fs::remove_dir_all(tmp.path().join("971")).unwrap();
            let later =
                <IdTestHost as crate::posture::host::PostureHost>::monotonic_ns() + 3_600 * S;
            let v = r
                .evaluate(&write_at(
                    FimOp::Created,
                    "/etc/systemd/system/snap-x-1.mount",
                    971,
                    later,
                ))
                .unwrap();
            assert_eq!(
                v.action,
                ResponseAction::KillProcess,
                "a snapd no longer running"
            );
            IdTestHost::set_file_id(REEXEC, None);
            IdTestHost::set_file_id("/usr/lib/snapd/snapd", None);
        }

        /// The carve-out changes only a destructive verdict: a `Log` of the
        /// inner rule (a held kill's High record) passes unchanged, even for
        /// snapd's own unit written by the host's snapd.
        #[test]
        fn a_log_verdict_passes_the_snapd_carve_out_unchanged() {
            struct LogHigh;
            impl Rule for LogHigh {
                fn id(&self) -> &'static str {
                    "NN-L-FIM-009_SystemdUnitDropped"
                }
                fn name(&self) -> &'static str {
                    "held"
                }
                fn category(&self) -> &'static str {
                    "fim_persistence"
                }
                fn attack(&self) -> &'static [AttackRef] {
                    &[]
                }
                fn evaluate(&self, event: &Event) -> Option<Verdict> {
                    let fe = as_fim(event)?;
                    Some(fim_verdict(
                        self,
                        fe,
                        ResponseAction::Log,
                        Severity::High,
                        "held",
                    ))
                }
            }
            let tmp = tempfile::TempDir::new().unwrap();
            let t = Tracker::new(tmp.path());
            IdTestHost::set_file_id(REEXEC, Some((STAT_DEV, SNAPD.1)));
            assert!(t.ingest_spawn_event(&exec(971, 1, REEXEC, SNAPD, 0, S)));
            running_proc(tmp.path(), 971, 1);
            let r = SnapdOwnUnits::new(
                Box::new(LogHigh),
                t,
                Arc::new(Facts::default().clean(SVC, &[971])),
            );
            let v = r
                .evaluate(&write_at(
                    FimOp::Created,
                    "/etc/systemd/system/snap-core-17292.mount",
                    971,
                    3 * S,
                ))
                .unwrap();
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::Log, Severity::High)
            );
            assert_eq!(v.reasoning, "held");
            IdTestHost::set_file_id(REEXEC, None);
        }

        /// Named test (the review of #574, F2 — its probe): root makes a
        /// "revision" directory of its own under /snap/snapd and puts any
        /// binary at usr/lib/snapd/snapd there — the host's file at a snapd
        /// image path, run by root from its shell, running, on a host with
        /// the snapd package — and writes a snap's service unit and its
        /// `.wants` link: High, the rule's verdict, not snapd's Low.
        #[test]
        fn a_root_made_snapd_revision_path_keeps_high() {
            let tmp = tempfile::TempDir::new().unwrap();
            let t = Tracker::new(tmp.path());
            const FAKE: &str = "/snap/snapd/99999/usr/lib/snapd/snapd";
            const ROOTFS: u64 = 2049; // the root file system, not a squashfs
            let id = (common::wire::exe::kernel_dev(ROOTFS), 31_337);
            IdTestHost::set_file_id(FAKE, Some((ROOTFS, 31_337)));
            IdTestHost::set_file_id("/usr/lib/snapd/snapd", Some((STAT_DEV + 1, DEB_SNAPD.1)));
            assert!(t.ingest_spawn_event(&exec(980, 1, "/usr/bin/bash", (KDEV, 10), 0, S)));
            assert!(t.ingest_spawn_event(&exec(990, 980, FAKE, id, 0, S)));
            running_proc(tmp.path(), 980, 1);
            running_proc(tmp.path(), 990, 980);
            let r = rule(t.clone(), Facts::default().clean(SESSION, &[980, 990]));
            for path in [
                "/etc/systemd/system/snap.a.b.service",
                "/etc/systemd/system/multi-user.target.wants/snap.a.b.service",
            ] {
                assert_eq!(
                    verdict(&r, path, 990),
                    (ResponseAction::KillProcess, Severity::High),
                    "{path}"
                );
            }
            IdTestHost::set_file_id(FAKE, None);
            IdTestHost::set_file_id("/usr/lib/snapd/snapd", None);
        }

        /// Named test (the review of #574, F2): snapd is the process
        /// systemd's snapd.service started — its main process, in its
        /// cgroup, started there, nothing injected, every process from the
        /// writer up to it the same, the package's binary on the host. The
        /// real daemon and its systemctl: Low. Each of these keeps High:
        /// - a file at a snap's revision path run as a daemon of root's
        ///   (PID 1's child) from a session, or a bind of root's file over
        ///   the real path run from a session (the host's file at the path);
        /// - one moved into snapd.service's cgroup (not started there);
        /// - the real daemon with code injected, or its marks not known;
        /// - its systemctl child with code injected;
        /// - a snapd image run by a process of the unit (not its main one);
        /// - a cgroup that only ends with snapd.service (a user's manager);
        /// - the unit's daemon on a host without the snapd package (a
        ///   transient unit under snapd's name).
        #[test]
        fn snapds_identity_is_snapd_services_process_with_clean_marks() {
            use crate::decision::rule_policy::Injected;
            let tmp = tempfile::TempDir::new().unwrap();
            let t = Tracker::new(tmp.path());
            IdTestHost::set_file_id(REEXEC, Some((STAT_DEV, SNAPD.1)));
            IdTestHost::set_file_id("/usr/lib/snapd/snapd", Some((STAT_DEV + 1, DEB_SNAPD.1)));
            const FAKE: &str = "/snap/snapd/99999/usr/lib/snapd/snapd";
            const ROOTFS: u64 = 2049;
            let fake = (common::wire::exe::kernel_dev(ROOTFS), 31_337);
            IdTestHost::set_file_id(FAKE, Some((ROOTFS, fake.1)));
            // the real daemon (re-executed) and its systemctl
            assert!(t.ingest_spawn_event(&exec(971, 1, "/usr/lib/snapd/snapd", DEB_SNAPD, 0, S)));
            assert!(t.ingest_spawn_event(&exec(971, 1, REEXEC, SNAPD, 0, S)));
            assert!(t.ingest_spawn_event(&exec(
                975,
                971,
                "/usr/bin/systemctl",
                (KDEV, 9),
                0,
                2 * S
            )));
            // a daemon seen only as the snap's image (its re-execution
            // only: the agent started after it)
            assert!(t.ingest_spawn_event(&exec(974, 1, REEXEC, SNAPD, 0, S)));
            // the second daemon: injected into, or its marks not known
            // (both, its start only, its injection only)
            for pid in [972, 973, 978, 979] {
                assert!(t.ingest_spawn_event(&exec(pid, 1, REEXEC, SNAPD, 0, S)));
            }
            // a systemctl of the real daemon, injected into
            assert!(t.ingest_spawn_event(&exec(
                976,
                971,
                "/usr/bin/systemctl",
                (KDEV, 9),
                0,
                2 * S
            )));
            // a process of the unit (forked by the daemon) running a snapd image
            assert!(t.ingest_spawn_event(&exec(977, 971, REEXEC, SNAPD, 0, 2 * S)));
            // root's file at a revision path, daemonized (PID 1's child)
            assert!(t.ingest_spawn_event(&exec(990, 1, FAKE, fake, 0, S)));
            // the same, moved into snapd.service's cgroup
            assert!(t.ingest_spawn_event(&exec(991, 1, FAKE, fake, 0, S)));
            // a bind of root's file over the real path, run from a session
            assert!(t.ingest_spawn_event(&exec(992, 1, REEXEC, SNAPD, 0, S)));
            // a namesake cgroup under a user's manager
            assert!(t.ingest_spawn_event(&exec(993, 1, REEXEC, SNAPD, 0, S)));
            for pid in [
                971, 972, 973, 974, 975, 976, 977, 978, 979, 990, 991, 992, 993,
            ] {
                running_proc(tmp.path(), pid, 1);
            }
            let facts = Facts::default()
                .clean(SVC, &[971, 974, 975, 977])
                .with(
                    972,
                    SVC,
                    Some(true),
                    Some(Injected::Yes {
                        by: 4000,
                        inherited: false,
                    }),
                )
                .with(973, SVC, None, None)
                .with(978, SVC, None, Some(Injected::No))
                .with(979, SVC, Some(true), None)
                .with(
                    976,
                    SVC,
                    Some(true),
                    Some(Injected::Yes {
                        by: 4000,
                        inherited: false,
                    }),
                )
                .clean(SESSION, &[990, 992])
                .with(991, SVC, Some(false), Some(Injected::No))
                .clean(
                    "/user.slice/user-0.slice/user@0.service/system.slice/snapd.service",
                    &[993],
                );
            let r = rule(t.clone(), facts);
            let own = "/etc/systemd/system/snap-core-17292.mount";
            for pid in [971, 974, 975] {
                assert_eq!(
                    verdict(&r, own, pid),
                    (ResponseAction::Log, Severity::Low),
                    "the real daemon's {pid}"
                );
            }
            for pid in [972, 973, 976, 977, 978, 979, 990, 991, 992, 993] {
                assert_eq!(
                    verdict(&r, own, pid),
                    (ResponseAction::KillProcess, Severity::High),
                    "{pid}"
                );
            }
            // no snapd package on the host: the unit's daemon is not snapd's
            IdTestHost::set_file_id("/usr/lib/snapd/snapd", None);
            for pid in [971, 974] {
                assert_eq!(
                    verdict(&r, own, pid),
                    (ResponseAction::KillProcess, Severity::High),
                    "no package: {pid}"
                );
            }
            IdTestHost::set_file_id(REEXEC, None);
            IdTestHost::set_file_id(FAKE, None);
        }

        /// The rule set wraps NN-L-FIM-009 in the carve-out, inside the
        /// administrator's and the switch's wrappers (a held kill stays the
        /// switch's).
        #[test]
        fn fim_009_is_wrapped_in_the_snapd_carve_out() {
            let src = include_str!("rules.rs");
            let set = &src[src.find("pub fn fim_rules_with_lineage").unwrap()..];
            let at = set.find("NnLFim009SystemdUnitDropped::<H>::new(").unwrap();
            let before = &set[..at];
            let wrap = before.rfind("SnapdOwnUnits::new(").unwrap();
            assert!(
                before[..wrap].trim_end().ends_with("admin(Box::new("),
                "{}",
                &before[wrap - 40..]
            );
            assert!(before[..wrap].contains("Box::new(SwitchHeld::new("));
        }
    }

    mod kmod_tree {
        use super::*;
        use crate::posture::host::testing::IdTestHost;
        use common::wire::exe::exe_flags::{KNOWN, ROOT_DIR};

        type Tracker = crate::posture::lineage::AuthSessionTracker<IdTestHost>;
        const S: u64 = 1_000_000_000;
        const STAT_DEV: u64 = 64769;
        const KDEV: u64 = common::wire::exe::kernel_dev(STAT_DEV);
        const KMOD: (u64, u64) = (KDEV, 7711);
        /// The uid of these tests' writes: the detection budget's pair.
        const UID: u32 = 4_242;

        fn exec(pid: u32, exe: &str, argv: &[&str], id: (u64, u64), start: u64) -> Event {
            Event::ProcessSpawn {
                pid,
                ppid: 1,
                uid: 0,
                gid: 0,
                comm: "kmod".into(),
                filename: exe.into(),
                timestamp_ns: start + S / 10,
                argv: argv.iter().map(|a| a.to_string()).collect(),
                parent_comm: String::new(),
                parent_start_ns: 0,
                start_ns: start,
                parent_is_kthread: false,
                exe: nn_model::ExeIdentity {
                    path: exe.into(),
                    dev: id.0,
                    ino: id.1,
                    flags: KNOWN | ROOT_DIR,
                    ..Default::default()
                },
                argv_truncated: false,
                filename_truncated: false,
                stdio: Default::default(),
            }
        }

        fn write_at(op: FimOp, path: &str, pid: u32, ts: u64) -> Event {
            let mut e = written_by(op, path, pid, "w");
            if let Event::Fim(fe) = &mut e {
                fe.timestamp_ns = ts;
                fe.modifier_uid = UID;
            }
            e
        }

        /// Lot 352: the index files depmod writes beside a version's
        /// modules, and nothing else.
        #[test]
        fn the_index_files_are_depmod_s_names_beside_a_version() {
            for p in [
                "/lib/modules/6.8.0-1-generic/modules.dep",
                "/lib/modules/6.8.0-1-generic/modules.dep.bin.tmp",
                "/usr/lib/modules/6.12.0-1-amd64/modules.alias",
            ] {
                assert!(is_kmod_index(p), "{p}");
            }
            for p in [
                "/lib/modules/modules.dep",
                "/lib/modules//modules.dep",
                "/lib/modules/6.8.0-1-generic/kernel/modules.x",
                "/lib/modules/6.8.0-1-generic/modules.d/evil.ko",
                "/lib/modules/6.8.0-1-generic/evil.ko",
                "/etc/modules.dep",
            ] {
                assert!(!is_kmod_index(p), "{p}");
            }
            assert!(in_kmod_tree("/usr/lib/modules/x/y.ko"));
            assert!(!in_kmod_tree("/usr/lib/modulesx/y.ko"));
        }

        /// Lot 352: a kernel package's thousands of writes below the tree
        /// are one Low record per package-manager process within the window,
        /// the rest counted as coalesced (at most 8 paths kept); another writer
        /// keeps the kill, and the same process past the window records
        /// again.
        #[test]
        fn a_package_transaction_s_tree_writes_are_coalesced_into_one_record() {
            // lot 376: the held counts are process-wide
            let _one = TAKE_HELD.lock();
            let (_tmp, t) = pkg_fixture();
            let rule = KmodTreeWrites::new(
                Box::new(PackageManaged::new(
                    Box::new(NnLFim008KernelModuleModified),
                    t.clone(),
                )),
                t,
            );
            let dir = "/usr/lib/modules/6.8.0-99-generic/kernel";
            let first = rule
                .evaluate(&write_at(
                    FimOp::Created,
                    &format!("{dir}/a.ko.dpkg-new"),
                    200,
                    10 * S,
                ))
                .expect("the first is recorded");
            assert_eq!(
                (first.action, first.severity),
                (ResponseAction::Log, Severity::Low)
            );
            for (i, leaf) in ["b.ko.dpkg-new", "c.ko.dpkg-new"].iter().enumerate() {
                let ts = (11 + i as u64) * S;
                assert!(
                    rule.evaluate(&write_at(FimOp::Created, &format!("{dir}/{leaf}"), 200, ts))
                        .is_none()
                );
            }
            let held: Vec<_> = crate::detection_budget::take_held()
                .into_iter()
                .filter(|h| h.rule == "NN-L-FIM-008_KernelModuleModified" && h.uid == UID)
                .collect();
            assert_eq!(held.len(), 1, "one held pair");
            assert_eq!(held[0].count, 2);
            assert!(held[0].samples.iter().any(|s| s.ends_with("c.ko.dpkg-new")));
            // the postinst's systemctl, another process of the transaction
            assert!(
                rule.evaluate(&write_at(
                    FimOp::Created,
                    &format!("{dir}/d.ko"),
                    400,
                    12 * S
                ))
                .is_some()
            );
            // not a package write: the kill
            let v = rule
                .evaluate(&write_at(
                    FimOp::Created,
                    &format!("{dir}/evil.ko"),
                    600,
                    12 * S,
                ))
                .unwrap();
            assert_eq!(v.action, ResponseAction::KillProcessTree);
            // past the window, a new record
            let later = 10 * S + KMOD_TRANSACTION_COALESCE_NS;
            assert!(
                rule.evaluate(&write_at(
                    FimOp::Created,
                    &format!("{dir}/e.ko"),
                    200,
                    later
                ))
                .is_some()
            );
            assert!(
                rule.evaluate(&write_at(
                    FimOp::Created,
                    &format!("{dir}/f.ko"),
                    200,
                    later + S
                ))
                .is_none()
            );
            // elsewhere: not the tree's
            assert!(
                rule.evaluate(&write_at(FimOp::Created, "/etc/x", 600, 12 * S))
                    .is_none()
            );
        }

        /// Lot 352: the remembered processes are bounded, the oldest
        /// forgotten first.
        #[test]
        fn the_coalesced_transactions_are_bounded() {
            let (_tmp, t) = pkg_fixture();
            let rule = KmodTreeWrites::new(Box::new(NnLFim008KernelModuleModified), t);
            for pid in 0..KMOD_TRANSACTIONS_MAX as u32 + 1 {
                assert!(rule.first.first_of_transaction(10_000 + pid, 0, S));
            }
            assert_eq!(rule.first.first.lock().len(), KMOD_TRANSACTIONS_MAX);
            assert!(
                rule.first.first_of_transaction(10_000, 0, 2 * S),
                "the oldest was forgotten"
            );
            assert!(!rule.first.first_of_transaction(
                10_000 + KMOD_TRANSACTIONS_MAX as u32,
                0,
                2 * S
            ));
            // a write timed before its process's first starts over
            assert!(rule.first.first_of_transaction(10_000, 0, S / 2));
        }

        /// The review of #583 (F6): a pid another process takes within the
        /// window (another start) records its own first write; the same
        /// process's next write is coalesced.
        #[test]
        fn a_pid_reused_within_the_window_records_its_own_first() {
            let first = TransactionFirsts::default();
            assert!(first.first_of_transaction(20_000, 7 * S, 10 * S));
            assert!(
                !first.first_of_transaction(20_000, 7 * S, 11 * S),
                "the same process"
            );
            assert!(
                first.first_of_transaction(20_000, 9 * S, 12 * S),
                "another process at the pid"
            );
            assert!(!first.first_of_transaction(20_000, 9 * S, 13 * S));
        }

        /// Lot 352: depmod — the host's kmod — writing the tree's indexes
        /// outside a package transaction (an administrator's `depmod -a`):
        /// a Low record. A module it writes, an index written by a copy of
        /// kmod or by another program, keep the kill.
        #[test]
        fn the_host_s_depmod_writing_an_index_is_recorded() {
            let tmp = tempfile::TempDir::new().unwrap();
            let t = Tracker::new(tmp.path());
            assert!(t.ingest_spawn_event(&exec(900, "/usr/bin/kmod", &["depmod", "-a"], KMOD, S)));
            assert!(t.ingest_spawn_event(&exec(901, "/tmp/kmod", &["depmod"], (KDEV, 9), S)));
            let rule = KmodTreeWrites::new(Box::new(NnLFim008KernelModuleModified), t);
            let index = "/lib/modules/6.8.0-1-generic/modules.dep.tmp";
            // kmod at either of its paths (merged-/usr or not)
            for (path, other) in [
                ("/usr/bin/kmod", "/bin/kmod"),
                ("/bin/kmod", "/usr/bin/kmod"),
            ] {
                IdTestHost::set_file_id(path, Some((STAT_DEV, KMOD.1)));
                IdTestHost::set_file_id(other, None);
                let v = rule
                    .evaluate(&write_at(FimOp::Created, index, 900, 2 * S))
                    .unwrap();
                assert_eq!(
                    (v.action, v.severity),
                    (ResponseAction::Log, Severity::Low),
                    "{path}"
                );
                assert!(v.reasoning.contains("depmod"), "the depmod carve-out");
            }
            for (path, pid) in [
                ("/lib/modules/6.8.0-1-generic/evil.ko", 900),
                (index, 901),
                (index, 902),
            ] {
                let v = rule
                    .evaluate(&write_at(FimOp::Created, path, pid, 2 * S))
                    .unwrap();
                assert_eq!(v.action, ResponseAction::KillProcessTree, "{path} by {pid}");
            }
            IdTestHost::set_file_id("/usr/bin/kmod", None);
            IdTestHost::set_file_id("/bin/kmod", None);
        }
    }

    // ── review 83 — account tools are recorded, not killed ────────────

    #[test]
    fn account_tools_are_recorded_not_killed() {
        let (_tmp, lineage) = exec_fixture(&[
            (300, "/usr/sbin/useradd", &["useradd", "-m", "nn3"]),
            (301, "/usr/bin/passwd", &["passwd"]),
            (302, "/usr/bin/systemd-sysusers", &["systemd-sysusers"]),
            (303, "/tmp/useradd", &["/tmp/useradd"]),
            (304, "/usr/bin/python3.12", &["python3", "-c", "x"]),
        ]);
        let rules = rules_by_id(&lineage);
        let fim003 = &rules["NN-L-FIM-003_SensitiveConfigModified"];
        let fim018 = &rules["NN-L-FIM-018_LastlogTampered"];
        let by = |path: &str, pid: u32, uid: u32, comm: &str| {
            let mut e = written_by(FimOp::Modified, path, pid, comm);
            if let Event::Fim(fe) = &mut e {
                fe.modifier_uid = uid;
            }
            e
        };
        // root's useradd: recorded at the rule's severity.
        for (rule, path) in [(fim003, "/etc/passwd"), (fim018, "/var/log/lastlog")] {
            let v = rule
                .evaluate(&by(path, 300, 0, "useradd"))
                .expect("records");
            assert_eq!(v.action, ResponseAction::Log, "{path}");
            assert_eq!(v.severity, Severity::High, "{path}");
            assert!(
                v.reasoning.contains("account tool /usr/sbin/useradd"),
                "{}",
                v.reasoning
            );
        }
        // a user's own passwd: recorded at Low.
        let v = fim003
            .evaluate(&by("/etc/shadow", 301, 1000, "passwd"))
            .unwrap();
        assert_eq!((v.action, v.severity), (ResponseAction::Log, Severity::Low));
        let v = fim003
            .evaluate(&by("/etc/passwd", 302, 0, "systemd-sysusers"))
            .unwrap();
        assert_eq!(v.action, ResponseAction::Log);
        // named like a tool, but not one: still acted on.
        for (pid, comm) in [(303, "useradd"), (304, "passwd"), (399, "useradd")] {
            let v = fim003.evaluate(&by("/etc/passwd", pid, 0, comm)).unwrap();
            assert_ne!(v.action, ResponseAction::Log, "pid {pid}");
            let v = fim018
                .evaluate(&by("/var/log/lastlog", pid, 0, comm))
                .unwrap();
            assert_ne!(v.action, ResponseAction::Log, "pid {pid}");
        }
    }

    // ── review 86 — file capability granted ───────────────────────────

    fn cap_set(path: &str, pid: u32, permitted: u64, namespaced: bool) -> Event {
        let mut e = written_by(FimOp::CapabilitySet, path, pid, "python3");
        if let Event::Fim(fe) = &mut e {
            fe.capability = Some(nn_model::telemetry::FileCapability {
                permitted,
                effective: true,
                namespaced,
            });
        }
        e
    }

    #[test]
    fn fim025_strips_a_granted_capability() {
        let r = NnLFim025FileCapabilityGranted::new(H::inert_installer_window());
        let v = r
            .evaluate(&cap_set("/opt/lab48/catcap", 42, 1 << 2, false))
            .expect("fires");
        assert_eq!(v.action, ResponseAction::StripFileCapability);
        assert_eq!(
            v.severity,
            Severity::Critical,
            "dac_read_search is root-equivalent"
        );
        assert_eq!(v.event_filename, "/opt/lab48/catcap");
        assert!(
            v.reasoning.contains("cap_dac_read_search, effective"),
            "{}",
            v.reasoning
        );
        let v = r
            .evaluate(&cap_set("/usr/local/bin/node", 42, 1 << 10, false))
            .unwrap();
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::StripFileCapability, Severity::High)
        );
        assert!(v.reasoning.contains("cap_net_bind_service"));
        // namespaced: only recorded.
        let v = r
            .evaluate(&cap_set("/home/u/ping", 42, 1 << 13, true))
            .unwrap();
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::Log, Severity::Medium)
        );
        // an empty set grants nothing; other ops are not this rule's.
        assert!(r.evaluate(&cap_set("/opt/x", 42, 0, false)).is_none());
        assert!(r.evaluate(&fim_event(FimOp::Modified, "/opt/x")).is_none());
        assert_eq!(
            capability_names((1 << 7) | (1 << 40) | (1 << 50)),
            "cap_setuid,cap_checkpoint_restore,cap_50"
        );
    }

    /// While the operator's trusted-installer window is open, a grant is
    /// recorded and kept.
    #[test]
    fn fim025_keeps_a_grant_inside_the_trusted_installer_window() {
        let v = NnLFim025FileCapabilityGranted::new(armed_override())
            .evaluate(&cap_set("/opt/app/bin", 42, 1 << 10, false))
            .unwrap();
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::Log, Severity::High)
        );
        assert!(
            v.reasoning.contains("trusted-installer window"),
            "{}",
            v.reasoning
        );
    }

    /// The package manager installs files with capabilities, and an
    /// administrator may grant one from a terminal: both recorded, the
    /// capability kept.
    #[test]
    fn fim025_package_manager_and_interactive_admin_keep_the_capability() {
        let (_tmp, lineage) = admin_fixture();
        let rules = rules_by_id(&lineage);
        let r = &rules["NN-L-FIM-025_FileCapabilityGranted"];
        // lot 373 (the review of #580, F1): a narrow grant (ping's
        // cap_net_raw) — a root-equivalent one stays High, the next test
        let v = r
            .evaluate(&cap_set("/usr/bin/ping", 200, 1 << 13, false))
            .unwrap();
        assert_eq!((v.action, v.severity), (ResponseAction::Log, Severity::Low));
        let v = r
            .evaluate(&cap_set("/usr/local/bin/node", 720, 1 << 10, false))
            .unwrap();
        assert_eq!(v.action, ResponseAction::Log);
        assert!(
            v.reasoning.contains("interactive sudo/su session"),
            "{}",
            v.reasoning
        );
        // a root shell with no sudo: stripped.
        let v = r.evaluate(&cap_set("/opt/x", 600, 1 << 7, false)).unwrap();
        assert_eq!(v.action, ResponseAction::StripFileCapability);
    }

    /// Lot 373 (named, the review of #580, F1: a package's root maintainer
    /// script may append any path to its own `.list` and grant it
    /// `cap_setuid`, or ship a helper of its own with it — Low on the PR's
    /// head): in a package transaction, a grant of a capability equivalent
    /// to root or of every capability is recorded High and kept (not
    /// stripped from the package's file), never Low; the narrow ones
    /// (`cap_net_raw`, `cap_net_admin`, …) stay Low. Outside the
    /// transaction, as before (stripped, Critical for a root-equivalent
    /// one).
    #[test]
    fn fim025_a_root_equivalent_grant_in_a_package_transaction_stays_high() {
        let (_tmp, lineage) = admin_fixture();
        let rules = rules_by_id(&lineage);
        let r = &rules["NN-L-FIM-025_FileCapabilityGranted"];
        for (bit, name) in [
            (7, "cap_setuid"),
            (6, "cap_setgid"),
            (21, "cap_sys_admin"),
            (16, "cap_sys_module"),
            (19, "cap_sys_ptrace"),
            (1, "cap_dac_override"),
            (2, "cap_dac_read_search"),
            (0, "cap_chown"),
            (3, "cap_fowner"),
            (39, "cap_bpf"),
            (17, "cap_sys_rawio"),
            (31, "cap_setfcap"),
        ] {
            for path in ["/usr/bin/python3.12", "/usr/lib/evil/helper"] {
                let v = r
                    .evaluate(&cap_set(path, 200, (1 << bit) | (1 << 13), false))
                    .unwrap();
                assert_eq!(
                    (v.action.clone(), v.severity),
                    (ResponseAction::Log, Severity::High),
                    "{name} on {path}"
                );
                assert!(v.reasoning.contains(name) && v.reasoning.contains("not lowered"));
            }
        }
        let v = r
            .evaluate(&cap_set("/usr/bin/python3.12", 200, u64::MAX, false))
            .unwrap();
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::Log, Severity::High)
        );
        // the narrow ones: Low, as before
        // (the soak's gst-ptp-helper: cap_sys_nice,cap_net_bind_service,
        // cap_net_admin)
        for bits in [
            1u64 << 13,
            (1 << 10) | (1 << 23),
            1 << 14,
            (1 << 23) | (1 << 10) | (1 << 12),
        ] {
            let v = r
                .evaluate(&cap_set("/usr/lib/x/helper", 200, bits, false))
                .unwrap();
            assert_eq!((v.action, v.severity), (ResponseAction::Log, Severity::Low));
        }
        // outside the transaction: stripped, as before
        let v = r
            .evaluate(&cap_set("/usr/bin/python3.12", 600, 1 << 7, false))
            .unwrap();
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::StripFileCapability, Severity::Critical)
        );
    }

    // ── external audit NN-AUD-284 — the package transaction proper ──

    /// External audit NN-AUD-284 (FIMR-010): `mandb` is no package
    /// manager. A user's process runs it (not set-id, so `LD_PRELOAD`
    /// applies) and has it fork `crontab`: on `main` the user's crontab
    /// install was Log + Low. The posture keeps its wider list.
    #[test]
    fn mandb_lineage_does_not_exempt_fim_rules() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        // the user's shell (900) → mandb (910) → crontab (920)
        lineage.ingest_spawn(900, 1, "/usr/bin/bash", 1);
        lineage.ingest_spawn(910, 900, "/usr/bin/mandb", 2);
        lineage.ingest_spawn(920, 910, "/usr/bin/crontab", 3);
        running_proc(tmp.path(), 910, 900);
        running_proc(tmp.path(), 920, 910);
        let rules = rules_by_id(&lineage);
        let mut e = written_by(
            FimOp::Created,
            "/var/spool/cron/crontabs/nn",
            920,
            "crontab",
        );
        if let Event::Fim(fe) = &mut e {
            fe.modifier_uid = 1000;
        }
        let v = built(rules["NN-L-FIM-007_CronDropInCreated"].as_ref(), &e)
            .expect("the crontab install fires");
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::KillProcess, Severity::High)
        );
        assert!(!v.reasoning.contains("package manager"), "{}", v.reasoning);
        assert!(lineage.is_system_daemon_mediated(920, crate::posture::lineage::AsOf::Now));
        assert!(!crate::posture::lineage::PACKAGE_MANAGER_EXES.contains(&"/usr/bin/mandb"));
    }

    /// NN-AUD-284: a process a finished transaction left behind is not
    /// exempt for good. dpkg (200) found running covers its child's writes;
    /// once it is gone they are covered for 30 s after it was last seen,
    /// then the rule's verdict stands.
    #[test]
    fn descendant_outliving_the_transaction_is_not_exempt() {
        let (tmp, lineage) = pkg_fixture();
        let rules = rules_by_id(&lineage);
        let r = &rules["NN-L-FIM-001_SystemBinaryModified"];
        let at = |pid: u32, ts_ns: u64| {
            let mut e = written_by(FimOp::Modified, "/usr/bin/rsync", pid, "sh");
            if let Event::Fim(fe) = &mut e {
                fe.timestamp_ns = ts_ns;
            }
            e
        };
        let t0 = 1_700_000_000_000_000_000u64;
        let s = 1_000_000_000u64;
        assert_eq!(
            r.evaluate(&at(300, t0)).unwrap().action,
            ResponseAction::Log
        );
        // dpkg exits; its child runs on
        std::fs::remove_dir_all(tmp.path().join("200")).unwrap();
        assert_eq!(
            r.evaluate(&at(300, t0 + 20 * s)).unwrap().action,
            ResponseAction::Log,
            "within the grace after dpkg was last seen running"
        );
        let v = r.evaluate(&at(300, t0 + 120 * s)).unwrap();
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::KillProcessTree, Severity::Critical),
            "two minutes after the transaction"
        );
        // apt-get (100) still runs, but the nearest package manager is the
        // finished dpkg: no cover from it.
        assert!(
            !lineage.is_package_transaction_write(
                300,
                crate::posture::lineage::AsOf::live(t0 + 120 * s)
            )
        );
        assert!(
            lineage.is_package_transaction_write(
                100,
                crate::posture::lineage::AsOf::live(t0 + 120 * s)
            )
        );
    }

    /// NN-AUD-284: a short `dpkg -i` that exited before any walk found it
    /// running covers what it and its children wrote within 60 s of its
    /// exec, not later.
    #[test]
    fn short_dpkg_write_within_grace_is_exempt() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        let exec_ns = 1_700_000_000_000_000_000u64;
        lineage.ingest_spawn(200, 1, "/usr/bin/dpkg", exec_ns);
        lineage.ingest_spawn(300, 200, "/bin/sh", exec_ns + 1_000);
        let rules = rules_by_id(&lineage);
        let r = &rules["NN-L-FIM-009_SystemdUnitDropped"];
        let at = |pid: u32, ts_ns: u64| {
            let mut e = written_by(
                FimOp::Created,
                "/usr/lib/systemd/system/x.service",
                pid,
                "dpkg",
            );
            if let Event::Fim(fe) = &mut e {
                fe.timestamp_ns = ts_ns;
            }
            e
        };
        let v = built(r.as_ref(), &at(200, exec_ns + 2_000_000_000)).unwrap();
        assert_eq!((v.action, v.severity), (ResponseAction::Log, Severity::Low));
        let v = built(r.as_ref(), &at(300, exec_ns + 59_000_000_000)).unwrap();
        assert_eq!(v.action, ResponseAction::Log);
        let v = built(r.as_ref(), &at(300, exec_ns + 61_000_000_000)).unwrap();
        assert_eq!(v.action, ResponseAction::KillProcess);
    }

    // ── Lot 292 (external bug hunt, editions 1.2/1.3): BUG-44 ──────────

    /// BUG-44: a stealer run as `python3 -O /tmp/steal.py /usr/bin/aws` (or
    /// `perl -X …`) is not the client its next argument names: the
    /// credential read (NN-L-FIM-011, a kill in every posture) is killed,
    /// and a root write of `/etc/passwd` claiming `useradd` (NN-L-FIM-003)
    /// is not downgraded to a record. Nor is one whose options the table
    /// cannot read (`python3 -Z …`): what it runs is not known.
    #[test]
    fn a_skipped_script_does_not_make_a_client() {
        let (_tmp, lineage) = exec_fixture(&[
            (
                600,
                "/usr/bin/python3.12",
                &["python3", "-O", "/tmp/steal.py", "/usr/bin/aws"],
            ),
            (
                601,
                "/usr/bin/perl",
                &["perl", "-X", "/tmp/steal.pl", "/usr/bin/aws"],
            ),
            (
                602,
                "/usr/bin/python3.12",
                &["python3", "-O", "/tmp/adduser.py", "/usr/sbin/useradd"],
            ),
            (
                603,
                "/usr/bin/python3.12",
                &["python3", "-Z", "/usr/bin/aws"],
            ),
        ]);
        let rules = rules_by_id(&lineage);
        let mut wrong = Vec::new();
        for pid in [600, 601, 603] {
            let v = rules["NN-L-FIM-011_AwsCredsRead"].evaluate(&read_by(
                "/root/.aws/credentials",
                pid,
                "python3",
            ));
            if v.as_ref().map(|v| &v.action) != Some(&ResponseAction::KillProcess) {
                wrong.push(format!("FIM-011 pid {pid}: {:?}", v.map(|v| v.action)));
            }
        }
        let mut e = written_by(FimOp::Modified, "/etc/passwd", 602, "useradd");
        if let Event::Fim(fe) = &mut e {
            fe.modifier_uid = 0;
        }
        let v = rules["NN-L-FIM-003_SensitiveConfigModified"].evaluate(&e);
        if v.as_ref().map(|v| &v.action) == Some(&ResponseAction::Log) {
            wrong.push("FIM-003 pid 602: kill downgraded to Log".to_string());
        }
        assert!(wrong.is_empty(), "{wrong:?}");
        // the record says what the kernel ran when the comm claims a client
        let v = rules["NN-L-FIM-011_AwsCredsRead"]
            .evaluate(&read_by("/root/.aws/credentials", 603, "aws"))
            .unwrap();
        assert!(
            v.reasoning.contains(
                "the kernel ran /usr/bin/python3.12 /usr/bin/aws (options not understood)"
            ),
            "{}",
            v.reasoning
        );
    }

    /// BUG-66 (external bug hunt, edition 1.3): "Ignores ... malformed
    /// rows; first match wins" — a malformed row with the name is skipped,
    /// the valid one after it wins.
    #[test]
    fn a_malformed_row_with_the_name_is_ignored() {
        let body = "root:x:0:0::/root:/bin/sh\nsyslog:x\nsyslog:x:104:110::/nonexistent:/usr/sbin/nologin\n";
        assert_eq!(parse_passwd_uid(body, "syslog"), Some(104));
        let body = "syslog:x:abc:110:::\nsyslog:x:104:110::/nonexistent:/usr/sbin/nologin\n";
        assert_eq!(
            parse_passwd_uid(body, "syslog"),
            Some(104),
            "non-numeric uid"
        );
    }

    /// BUG-73 (external bug hunt, edition 1.3): inside an OPEN
    /// trusted-installer window an in-place write of our own unit in the
    /// vendor directory, by a writer outside a package transaction, is
    /// NN-L-FIM-009's audit record — no rule of the set kills its writer.
    #[test]
    fn own_vendor_unit_in_open_window_is_audit_only() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        let rules = fim_rules_with_lineage(armed_override(), lineage);
        let ev = fim_event(
            FimOp::Modified,
            "/usr/lib/systemd/system/northnarrow-agent.service",
        );
        let verdicts: Vec<Verdict> = rules.iter().filter_map(|r| r.evaluate(&ev)).collect();
        assert!(
            verdicts
                .iter()
                .any(|v| v.rule_id == "NN-L-FIM-009_SystemdUnitDropped"
                    && v.action == ResponseAction::Log
                    && v.severity == Severity::Low),
            "{verdicts:?}"
        );
        for v in &verdicts {
            assert_eq!(
                v.action,
                ResponseAction::Log,
                "{} answers {:?}/{:?} to the authorised installer",
                v.rule_id,
                v.action,
                v.severity
            );
        }
    }

    // ── Lot 299: BUG-73's controls ──────────────────────────────────

    /// The whole FIM set, its package carve-out over an empty lineage (the
    /// writer is no package transaction), and its verdicts on `ev`.
    fn set_verdicts(
        window: Arc<crate::posture::host::testing::TestWindow>,
        ev: &Event,
    ) -> Vec<Verdict> {
        let tmp = tempfile::TempDir::new().unwrap();
        let rules = fim_rules_with_lineage(window, AuthSessionTracker::new(tmp.path()));
        rules.iter().filter_map(|r| r.evaluate(ev)).collect()
    }

    fn fim001(verdicts: &[Verdict]) -> Option<(ResponseAction, Severity)> {
        verdicts
            .iter()
            .find(|v| v.rule_id == "NN-L-FIM-001_SystemBinaryModified")
            .map(|v| (v.action.clone(), v.severity))
    }

    /// Every own unit and drop-in the vendor directory can hold, written in
    /// place inside an OPEN window: recorded by NN-L-FIM-009 at Log/Low,
    /// killed by no rule; the `/lib/` and `/etc/` spellings were never
    /// NN-L-FIM-001's.
    #[test]
    fn every_own_vendor_unit_in_open_window_is_audit_only() {
        let mut paths: Vec<&str> = OWN_SYSTEMD_UNITS
            .iter()
            .copied()
            .filter(|p| p.starts_with("/usr/lib/"))
            .collect();
        assert_eq!(paths.len(), 4, "{paths:?}");
        paths.push("/usr/lib/systemd/system/northnarrow-agent.service.d/10-x.conf");
        paths.push("/usr/lib/systemd/system/northnarrow.slice.d/50-MemoryMax.conf");
        for p in paths {
            let v = set_verdicts(armed_override(), &fim_event(FimOp::Modified, p));
            assert!(
                v.iter()
                    .any(|v| v.rule_id == "NN-L-FIM-009_SystemdUnitDropped"
                        && v.action == ResponseAction::Log
                        && v.severity == Severity::Low),
                "{p}: {v:?}"
            );
            assert!(
                v.iter().all(|v| v.action == ResponseAction::Log),
                "{p}: {v:?}"
            );
        }
    }

    /// Control: with the window CLOSED our own vendor unit written in place
    /// is still NN-L-FIM-001's kill (KillProcessTree, Critical).
    #[test]
    fn own_vendor_unit_with_the_window_closed_is_killed() {
        for p in [
            "/usr/lib/systemd/system/northnarrow-agent.service",
            "/usr/lib/systemd/system/northnarrow-agent.service.d/10-x.conf",
        ] {
            let v = set_verdicts(H::inert_installer_window(), &fim_event(FimOp::Modified, p));
            assert_eq!(
                fim001(&v),
                Some((ResponseAction::KillProcessTree, Severity::Critical)),
                "{p}: {v:?}"
            );
        }
    }

    /// Control: inside an OPEN window a FOREIGN unit in the vendor
    /// directory, a path that only looks like ours, and any other file under
    /// `/usr/lib/` are still NN-L-FIM-001's kill.
    #[test]
    fn foreign_vendor_unit_in_open_window_is_killed() {
        for p in [
            "/usr/lib/systemd/system/evil.service",
            "/usr/lib/systemd/system/northnarrow-agent.service.bak",
            "/usr/lib/systemd/system/northnarrow-agent.service.d/x.service",
            "/usr/lib/systemd/system/evil.service.d/override.conf",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
        ] {
            let v = set_verdicts(armed_override(), &fim_event(FimOp::Modified, p));
            assert_eq!(
                fim001(&v),
                Some((ResponseAction::KillProcessTree, Severity::Critical)),
                "{p}: {v:?}"
            );
        }
    }

    /// Control: the carve-out is the write NN-L-FIM-009 records. A
    /// permission change that grants power over our own vendor unit (which
    /// NN-L-FIM-009 does not record) is still NN-L-FIM-001's kill inside an
    /// OPEN window.
    #[test]
    fn own_vendor_unit_permission_grant_in_open_window_is_killed() {
        let ev = attr_event(
            "/usr/lib/systemd/system/northnarrow-agent.service",
            (0o644, 0, 0),
            (0o666, 0, 0),
        );
        let v = set_verdicts(armed_override(), &ev);
        assert_eq!(
            fim001(&v),
            Some((ResponseAction::KillProcessTree, Severity::Critical)),
            "{v:?}"
        );
    }

    // ── Lot 310 (external bug hunt, edition 1.4): the downstream effect
    // of BUG-97, BUG-99, BUG-100, N3 on NN-L-FIM-011 (High, KillProcess) ──
    mod bug97_downstream {
        use super::*;

        /// A process that names `/usr/bin/aws` only through an argv the
        /// option table misread is no `aws` client: its read of the AWS
        /// credentials is NN-L-FIM-011's (High, KillProcess). Before lot
        /// 310 the rule was silent: `OwnClient` took it for the client.
        #[test]
        fn bug97_downstream_fim011_acts_on_a_spoofed_aws_identity() {
            let (_tmp, lineage) = exec_fixture(&[
                (
                    300,
                    "/usr/bin/bash",
                    &["bash", "-noprofile", "/tmp/steal.sh", "x", "/usr/bin/aws"],
                ),
                (
                    301,
                    "/usr/bin/node",
                    &["node", "--eval=steal()", "/usr/bin/aws"],
                ),
                (
                    302,
                    "/usr/bin/zsh",
                    &["zsh", "-ovi", "/tmp/steal.zsh", "/usr/bin/aws"],
                ),
                (
                    303,
                    "/usr/bin/node",
                    &["node", "--run", "x", "/usr/bin/aws"],
                ),
                (
                    304,
                    "/usr/bin/bash",
                    &["bash", "-rcfile", "/etc/x", "/tmp/steal.sh", "/usr/bin/aws"],
                ),
                (
                    305,
                    "/bin/busybox",
                    &["sh", "/tmp/steal.sh", "/usr/bin/aws"],
                ),
            ]);
            let rules = rules_by_id(&lineage);
            let rule = rules.get("NN-L-FIM-011_AwsCredsRead").unwrap();
            let mut silent = Vec::new();
            for (pid, bug) in [
                (300, "BUG-97"),
                (301, "BUG-99"),
                (302, "BUG-100"),
                (303, "N3"),
                (304, "BUG-97 -rcfile"),
                (305, "busybox sh"),
            ] {
                if rule
                    .evaluate(&read_by("/root/.aws/credentials", pid, "aws"))
                    .is_none()
                {
                    silent.push(bug);
                }
            }
            assert!(
                silent.is_empty(),
                "NN-L-FIM-011 silent on ~/.aws/credentials read by a spoofed `aws`: {silent:?}"
            );
        }

        /// Guard: the real client still passes (`own_clients_are_told_by_their_exec`).
        #[test]
        fn bug97_downstream_guard_real_client_passes() {
            let (_tmp, lineage) = exec_fixture(&[(
                310,
                "/usr/bin/python3.12",
                &["/usr/bin/python3", "/usr/bin/aws", "s3"],
            )]);
            let rules = rules_by_id(&lineage);
            let rule = rules.get("NN-L-FIM-011_AwsCredsRead").unwrap();
            assert!(
                rule.evaluate(&read_by("/root/.aws/credentials", 310, "aws"))
                    .is_none()
            );
        }
    }
}
