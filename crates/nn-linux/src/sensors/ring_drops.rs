//! Userland side of the per-ring drop counters (`RING_DROPS` per-CPU map,
//! `common::ring_drops`). A sampler task sums the per-CPU values every
//! [`SAMPLE_SECS`], keeps the totals in process-wide atomics (read by the
//! admin socket for `nn-admin status`) and logs every increase at WARN
//! with the ring's name — a dropped event is a blind spot the operator
//! must see, not a silent counter.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::late_audit::{AuditHandle, LateAudit};

use aya::Ebpf;
use aya::maps::{MapData, PerCpuArray};
use common::ring_drops::{RING_DROP_NAMES, RING_DROP_SLOTS, ring_slot};
use tracing::{debug, info, warn};

/// Sampling period.
pub const SAMPLE_SECS: u64 = 10;
/// Map name in the eBPF object.
pub const MAP_NAME: &str = "RING_DROPS";

/// Audit op of a visibility loss (adversarial finding: a flood that fills a
/// ring and hides the next event must not be a journal line only).
pub const AUDIT_OP: &str = "ringbuf_drop";
/// At most one audit entry per ring per window (the WARN stays per sample).
pub const AUDIT_WINDOW_SECS: u64 = 600;

/// What [`install`] gives the start (R11c, lab PR 264): the sampler's
/// audit log and posture, bound once they exist (the sampler starts
/// earlier, with the eBPF object), and why the counters could not be armed.
/// They were process-wide statics that `set_audit_log` and `set_posture`
/// filled.
#[derive(Clone, Default)]
pub struct RingDrops {
    audit: LateAudit,
    posture: Arc<OnceLock<PostureSink>>,
    install_failure: Option<String>,
    /// The map, shared with the pumps that watch their own slots
    /// ([`LossWatch`]).
    map: Option<Arc<PerCpuArray<MapData, u64>>>,
}

/// Review of #495, D3: a DNS sensor's losses, read by its pump at the start
/// of each pass — its ring full, its records held back by a process's or a
/// user's budget. They grew since the last pass: the DNS evidence is
/// incomplete host-wide (the pump degrades the resolved table), whoever
/// lost the record. A pass that serves a connect began after the connect,
/// so it sees every loss before it.
pub struct LossWatch {
    map: Option<Arc<PerCpuArray<MapData, u64>>>,
    slots: &'static [u32],
    last: Option<u64>,
    /// Tests: the reads to give, in order, in place of a map's.
    #[cfg(test)]
    script: Option<std::collections::VecDeque<Option<u64>>>,
}

impl LossWatch {
    /// A watch with no map (the counters not installed, a signed
    /// degradation): every pass is a loss (the second review of #495, R3 —
    /// no counters, no evidence of no loss).
    pub fn none() -> Self {
        Self {
            map: None,
            slots: &[],
            last: None,
            #[cfg(test)]
            script: None,
        }
    }

    /// Tests: a watch whose reads are `reads`, the first the base.
    #[cfg(test)]
    pub fn scripted(reads: &[Option<u64>]) -> Self {
        let mut w = Self::none();
        let mut q: std::collections::VecDeque<Option<u64>> = reads.iter().copied().collect();
        w.last = q.pop_front().flatten();
        w.script = Some(q);
        w
    }

    /// The slots' sum now; `None` when it cannot be read.
    fn read(&self) -> Option<u64> {
        let map = self.map.as_ref()?;
        let mut sum = 0u64;
        for slot in self.slots {
            // lot 353 (#563 F2): no per-thread read of /sys by path
            let per_cpu = antitamper_bpf::per_cpu::sum(map, *slot).ok()?;
            sum = sum.saturating_add(per_cpu);
        }
        Some(sum)
    }

    /// The losses grew since the last call: a loss, counters that cannot be
    /// read, or no counters at all (no evidence of none). The first read
    /// sets the base.
    pub fn grew(&mut self) -> bool {
        #[cfg(test)]
        if let Some(q) = self.script.as_mut() {
            let now = q.pop_front().unwrap_or(self.last);
            return self.grew_to(now);
        }
        if self.map.is_none() {
            return true;
        }
        let now = self.read();
        self.grew_to(now)
    }

    fn grew_to(&mut self, now: Option<u64>) -> bool {
        match (self.last, now) {
            (_, None) => true,
            (None, Some(n)) => {
                self.last = Some(n);
                false
            }
            (Some(p), Some(n)) => {
                self.last = Some(n);
                n > p
            }
        }
    }
}

impl RingDrops {
    /// The audit log's slot the sampler signs with, for the DNS response
    /// pump's `nodns_coverage_lost` rows (bound with the sampler's).
    pub fn audit(&self) -> LateAudit {
        self.audit.clone()
    }

    /// A watch of `slots`, its base read now.
    pub fn loss_watch(&self, slots: &'static [u32]) -> LossWatch {
        let mut w = LossWatch {
            map: self.map.clone(),
            slots,
            last: None,
            #[cfg(test)]
            script: None,
        };
        if w.map.is_some() {
            let now = w.read();
            w.last = now;
        }
        w
    }
}

impl RingDrops {
    /// Hand the signed audit log to the sampler (the start's late binding,
    /// once it exists): a failed install is signed now.
    pub fn bind_audit_log(&self, log: Option<AuditHandle>) {
        if let Some(l) = log {
            if let Some(detail) = &self.install_failure {
                attest_install_failure(&l, detail);
            }
            self.audit.bind(Some(l));
        }
    }

    /// Hand the posture machine (and the trusted-installer window) to the
    /// sampler, so a security ring that loses events raises ALERTED.
    pub fn bind_posture(
        &self,
        posture: crate::posture::PostureMachine,
        installer: Option<Arc<crate::anti_tamper::trusted_installer::TrustedInstallerOverride>>,
    ) {
        let _ = self.posture.set(PostureSink { posture, installer });
    }

    /// Third review of #475: `TelemetryLoss` for signals lost outside the
    /// rings and the bus (the lineage's hard bound dropped the entries of
    /// live processes, whose events are then judged "not known"), with the
    /// same exemptions; nothing before the posture is bound.
    pub fn raise_loss_signal(&self, what: &str, source: &str, reason: &str) {
        raise_signal_loss(&self.posture, what, source, reason);
    }
}

fn audit_drop(audit: &LateAudit, ring: &str, dropped: u64, total: u64) {
    let Some(log) = audit.get() else { return };
    let draft = crate::audit::AuditEntryDraft {
        op: AUDIT_OP.to_string(),
        extra: serde_json::json!({ "ring": ring, "dropped_since_last_sample": dropped, "total": total }),
        key_fp: "agent-self".to_string(),
        cosigner_fps: Vec::new(),
        result: "detected".to_string(),
        client_pid: std::process::id(),
        client_uid: 0,
        client_comm: "northnarrow-agent".to_string(),
        client_exe: None,
    };
    if let Err(e) = log.lock().append(draft) {
        warn!(error = format!("{e:#}"), "ring-drop audit entry failed");
    }
}

static TOTALS: [AtomicU64; RING_DROP_SLOTS as usize] =
    [const { AtomicU64::new(0) }; RING_DROP_SLOTS as usize];

/// Cumulative drops per ring, `(name, count)`, every slot.
pub fn snapshot() -> Vec<(&'static str, u64)> {
    RING_DROP_NAMES
        .iter()
        .enumerate()
        .map(|(i, n)| (*n, TOTALS[i].load(Ordering::Relaxed)))
        .collect()
}

/// Only the rings that dropped something.
pub fn snapshot_nonzero() -> Vec<(String, u64)> {
    snapshot()
        .into_iter()
        .filter(|(_, c)| *c > 0)
        .map(|(n, c)| (n.to_string(), c))
        .collect()
}

/// Sum over every ring.
pub fn total() -> u64 {
    TOTALS.iter().map(|a| a.load(Ordering::Relaxed)).sum()
}

/// Sum the per-CPU values of every slot. External audit SNS-009: a failed
/// read is `None`, not zero (zero rewrote the total shown by `nn-admin
/// status` and skewed the next sample's delta).
fn read_map(map: &PerCpuArray<MapData, u64>) -> Vec<Option<u64>> {
    (0..RING_DROP_SLOTS)
        .map(|slot| {
            // lot 353 (#563 F2): no per-thread read of /sys by path
            antitamper_bpf::per_cpu::sum(map, slot).ok()
        })
        .collect()
}

/// External audit SNS-009: this sample's totals. A slot that could not be
/// read keeps its previous total (WARN once until it reads again).
fn merge_sample(prev: &[u64], now: &[Option<u64>], failing: &mut [bool]) -> Vec<u64> {
    prev.iter()
        .zip(now.iter())
        .enumerate()
        .map(|(i, (&p, n))| match n {
            Some(v) => {
                failing[i] = false;
                *v
            }
            None => {
                if !failing[i] {
                    failing[i] = true;
                    warn!(
                        ring = RING_DROP_NAMES[i],
                        "ring-drop counter unreadable — keeping the previous total"
                    );
                }
                p
            }
        })
        .collect()
}

/// External audit SNS-009: the rings whose loss hides security evidence.
/// A drop there raises `TriggerType::TelemetryLoss` (ALERTED).
pub const SECURITY_RINGS: [u32; 11] = [
    ring_slot::EXEC,
    ring_slot::FS_PROTECT,
    ring_slot::OPEN_SENSOR,
    ring_slot::FIM,
    ring_slot::MODULE_LOAD,
    ring_slot::BPF,
    // External audit EBPF-009: a refused write-then-close marker hides an
    // in-place modification of a watched file.
    ring_slot::FIM_DIRTY_FULL,
    // External audit EBPF-017: anti-tamper task denials (signals, ptrace
    // on a protected pid) the kernel held back over its per-CPU budget.
    // The first denial already raised the decisive trigger; a burst past
    // the budget is a loss of evidence the operator must see.
    ring_slot::TASK_DENIAL_RATE,
    // Lot 293 (external bug hunt BUG37): the refusals signed at every
    // attempt (a protected file's unlink, rename, write-open…) held back
    // over their own per-CPU budget — a loop of them is refused and seen,
    // its records past the budget a loss the operator must see. Lot 318
    // (the review of #545, F1 and F7): the decisive ones only; the
    // non-decisive (`minor_denial_rate`: an administrator's `bpftool map
    // list` past 50 handles on a CPU) are counted and signed, not a loss.
    ring_slot::DENIAL_RATE,
    // Lab PR 223: an exec quarantine candidate the ring could not hold
    // ran unstopped and unscanned.
    ring_slot::EXECQ,
    // Lab PR 226: an exec policy report lost — a deny (or an environment
    // or mapping finding) without its record.
    ring_slot::EXECPOL,
];

/// Events a security ring may lose within one sample before the posture
/// moves. A flood that hides an event loses many more; a stray reservation
/// failure under load does not alert. Bursts beyond it from a package
/// transaction or a trusted-installer window are exempt (review 45 measured
/// 1 261 and 4 597 drops on a `daemon-reload` and an install burst).
pub const TELEMETRY_LOSS_THRESHOLD: u64 = 64;

/// Lot 318 (the review of #545, F1): the budgets of the decisive refusals —
/// the ones signed at each attempt ([`ring_slot::DENIAL_RATE`]) and the task
/// denials ([`ring_slot::TASK_DENIAL_RATE`]). One held back is a loss at
/// once, not past [`TELEMETRY_LOSS_THRESHOLD`]: their budget is theirs alone
/// (the non-decisive records spend `minor_denial_rate`: the re-check of
/// #545, R1 and R2, moved there the kprobes and lockdown switches, the
/// renices, the sysctl writes and opt-outs, the exempt-cgroup moves and the
/// code-injection records, which had shared these two), so a drop there
/// means more decisive refusals in a second on one CPU than the budget
/// records — every one of them an attack on the agent.
pub const DECISIVE_DENIAL_BUDGETS: [u32; 2] = [ring_slot::DENIAL_RATE, ring_slot::TASK_DENIAL_RATE];

/// `(ring, dropped this sample)` for the security rings above their
/// threshold: [`TELEMETRY_LOSS_THRESHOLD`], none for
/// [`DECISIVE_DENIAL_BUDGETS`].
fn security_losses(prev: &[u64], cur: &[u64]) -> Vec<(&'static str, u64)> {
    SECURITY_RINGS
        .iter()
        .map(|&slot| (slot, slot as usize))
        .filter_map(|(slot, i)| {
            let d = cur[i].saturating_sub(prev[i]);
            let threshold = if DECISIVE_DENIAL_BUDGETS.contains(&slot) {
                0
            } else {
                TELEMETRY_LOSS_THRESHOLD
            };
            (d > threshold).then_some((RING_DROP_NAMES[i], d))
        })
        .collect()
}

/// The posture a loss of security events raises, and the trusted-installer
/// window that exempts it (lab PR 267: the event bus's loss recorder raises
/// it too, `sensors::bus`).
pub(crate) struct PostureSink {
    pub(crate) posture: crate::posture::PostureMachine,
    pub(crate) installer:
        Option<Arc<crate::anti_tamper::trusted_installer::TrustedInstallerOverride>>,
}

/// Package managers whose run, as root, is a package transaction. Their
/// bursts (maintainer scripts, unit reloads) legitimately overflow rings.
const PACKAGE_MANAGER_EXES: &[&str] = &[
    "/usr/bin/apt",
    "/usr/bin/apt-get",
    "/usr/bin/aptitude",
    "/usr/bin/dpkg",
    "/usr/bin/rpm",
    "/usr/bin/microdnf",
    "/usr/bin/zypper",
];

/// Package managers that are interpreter scripts (`/proc/<pid>/exe` is the
/// interpreter): matched by the script the interpreter runs, root processes
/// only. Lot 310: read by the interpreters' one reader (`python3 -E
/// /usr/bin/dnf` runs dnf; `cat /usr/bin/dnf` and `python3 -c …
/// /usr/bin/dnf` run none) — it was the cmdline's second word, whatever the
/// executable.
const PACKAGE_MANAGER_SCRIPTS: &[&str] = &[
    "/usr/bin/dnf",
    "/usr/bin/dnf-3",
    "/usr/bin/yum",
    "/usr/bin/unattended-upgrade",
];

/// A package transaction is running: a root process (effective uid 0) runs
/// a package manager. An unprivileged user running `dpkg -l` does not
/// count, so a user cannot open the exemption for their own flood.
fn package_transaction_running(proc_root: &std::path::Path) -> bool {
    // lot 353 (#563 F2): beneath the anchored /proc root
    let Ok(dir) = antitamper_bpf::kernel_roots::read_dir(proc_root) else {
        return false;
    };
    dir.into_iter().any(|name| {
        let Some(pid) = name
            .to_str()
            .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        else {
            return false;
        };
        let base = proc_root.join(pid);
        let root = crate::state_read::read_state(base.join("status"))
            .ok()
            .and_then(|st| {
                st.lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .and_then(|u| u.split_whitespace().nth(1).map(|e| e == "0"))
            })
            .unwrap_or(false);
        if !root {
            return false;
        }
        let exe = image_path(&base);
        if PACKAGE_MANAGER_EXES
            .iter()
            .any(|p| exe == std::path::Path::new(p))
        {
            return true;
        }
        let Ok(cmdline) = antitamper_bpf::kernel_roots::read_all(base.join("cmdline")) else {
            return false;
        };
        nn_core::posture::lineage::ExecIdentity::of_exec(&exe.to_string_lossy(), &argv_of(&cmdline))
            .script()
            .is_some_and(|s| PACKAGE_MANAGER_SCRIPTS.contains(&s))
    })
}

/// Lot 310 (the review of #539, finding 8): the image a process runs, as
/// the path it was executed by: the kernel's ` (deleted)` dropped when the
/// image is indeed unlinked (its link count 0, by its identity: a file
/// named `x (deleted)` keeps its name) — an upgrade of python inside the
/// transaction unlinks dnf's interpreter, which is still python.
fn image_path(proc_pid: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::MetadataExt;
    let exe = antitamper_bpf::kernel_roots::read_link(proc_pid.join("exe")).unwrap_or_default();
    let unlinked =
        antitamper_bpf::kernel_roots::metadata(proc_pid.join("exe")).is_ok_and(|m| m.nlink() == 0);
    executed_path(exe, unlinked)
}

/// The path an image was executed by, from its `exe` link's text and
/// whether the image is unlinked ([`image_path`]).
fn executed_path(link: std::path::PathBuf, unlinked: bool) -> std::path::PathBuf {
    match link.to_string_lossy().strip_suffix(" (deleted)") {
        Some(path) if unlinked => std::path::PathBuf::from(path),
        _ => link,
    }
}

/// A `cmdline`'s arguments: its NUL-separated words, the final NUL
/// dropped and no other (lot 310, finding 8: an empty argument is one —
/// `python3 -W '' /tmp/x.py /usr/bin/dnf` runs `/tmp/x.py`).
fn argv_of(cmdline: &[u8]) -> Vec<String> {
    nn_core::posture::lineage::argv_of_cmdline(cmdline)
}

/// External audit SNS-009: security rings lost events — raise
/// `TelemetryLoss` (ALERTED), except during a trusted-installer window or a
/// package transaction. The signed `ringbuf_drop` entry is written anyway.
fn raise_telemetry_loss(posture: &OnceLock<PostureSink>, lost: &[(&'static str, u64)]) {
    raise_loss(posture, lost, "security ring")
}

/// [`raise_telemetry_loss`] for the events `source` lost (lab PR 267: `event
/// bus` queues as well as security rings), with the same exemptions.
pub(crate) fn raise_loss(posture: &OnceLock<PostureSink>, lost: &[(&str, u64)], source: &str) {
    let what = lost
        .iter()
        .map(|(r, d)| format!("{r} {d}"))
        .collect::<Vec<_>>()
        .join(", ");
    let reason = format!("{source} events dropped in {SAMPLE_SECS} s: {what}");
    raise_signal_loss(posture, &what, source, &reason);
}

/// `TelemetryLoss` with its own `reason` (R12b: the bus's cap of root's
/// floods, events counted but not judged one by one); not inside a
/// trusted-installer window or a package transaction, as [`raise_loss`].
pub(crate) fn raise_signal_loss(
    posture: &OnceLock<PostureSink>,
    what: &str,
    source: &str,
    reason: &str,
) {
    let Some(sink) = posture.get() else { return };
    if sink.installer.as_ref().is_some_and(|i| i.is_window_open()) {
        info!(lost = %what, source, "event drops during a trusted-installer window — posture not raised");
        return;
    }
    if package_transaction_running(std::path::Path::new("/proc")) {
        info!(lost = %what, source, "event drops during a package transaction — posture not raised");
        return;
    }
    if let Some(state) = sink
        .posture
        .raise_signal(nn_model::posture_types::TriggerType::TelemetryLoss, reason)
    {
        warn!(
            state = %state.kind(),
            trigger = "TelemetryLoss",
            lost = %what,
            "POSTURE TRANSITION"
        );
    }
}

/// External audit SNS-009: why the counters could not be armed, attested
/// in the signed chain once the audit log exists ([`RingDrops`]).
fn attest_install_failure(log: &AuditHandle, detail: &str) {
    let draft = crate::audit::AuditEntryDraft {
        op: crate::self_integrity::AUDIT_OP.to_string(),
        extra: serde_json::json!({ "kind": "subsystem_degraded", "detail": detail, "at_boot": true }),
        key_fp: "agent-self".to_string(),
        cosigner_fps: Vec::new(),
        result: "detected".to_string(),
        client_pid: std::process::id(),
        client_uid: 0,
        client_comm: "northnarrow-agent".to_string(),
        client_exe: None,
    };
    if let Err(e) = log.lock().append(draft) {
        warn!(
            error = format!("{e:#}"),
            "attesting the ring-drop counters' absence failed"
        );
    }
}

/// Take the `RING_DROPS` map from the loaded object and start the
/// sampler. A missing or mistyped map is a WARN and, once the audit log is
/// bound ([`RingDrops::bind_audit_log`]), a signed `subsystem_degraded`
/// (drops then go uncounted).
pub fn install(ebpf: &mut Ebpf) -> RingDrops {
    let failed = |detail: String| RingDrops {
        install_failure: Some(detail),
        ..RingDrops::default()
    };
    let Some(map) = ebpf.take_map(MAP_NAME) else {
        warn!(
            map = MAP_NAME,
            "ring-drop counters not exported by the eBPF object — drops will not be counted"
        );
        return failed(format!(
            "ring-drop counters unavailable: map {MAP_NAME} not exported by the eBPF object; ring drops are not counted"
        ));
    };
    let map: PerCpuArray<MapData, u64> = match PerCpuArray::try_from(map) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, map = MAP_NAME, "ring-drop map has an unexpected type — drops will not be counted");
            return failed(format!(
                "ring-drop counters unavailable: map {MAP_NAME} has an unexpected type ({e}); ring drops are not counted"
            ));
        }
    };
    let map = Arc::new(map);
    let bindings = RingDrops {
        map: Some(Arc::clone(&map)),
        ..RingDrops::default()
    };
    let (audit, posture) = (bindings.audit.clone(), Arc::clone(&bindings.posture));
    info!(
        rings = RING_DROP_SLOTS,
        every_secs = SAMPLE_SECS,
        "ring-drop counters armed"
    );
    tokio::spawn(async move {
        let mut prev = vec![0u64; RING_DROP_SLOTS as usize];
        let mut failing = vec![false; RING_DROP_SLOTS as usize];
        let mut last_audit: Vec<Option<Instant>> = vec![None; RING_DROP_SLOTS as usize];
        loop {
            tokio::time::sleep(Duration::from_secs(SAMPLE_SECS)).await;
            let now = merge_sample(&prev, &read_map(&map), &mut failing);
            for (i, (&n, &p)) in now.iter().zip(prev.iter()).enumerate() {
                TOTALS[i].store(n, Ordering::Relaxed);
                if n > p {
                    let due = last_audit[i]
                        .map(|t| t.elapsed() >= Duration::from_secs(AUDIT_WINDOW_SECS))
                        .unwrap_or(true);
                    if due {
                        last_audit[i] = Some(Instant::now());
                        audit_drop(&audit, RING_DROP_NAMES[i], n - p, n);
                    }
                    warn!(
                        ring = RING_DROP_NAMES[i],
                        dropped_since_last_sample = n - p,
                        total = n,
                        "{}",
                        drop_warning(i)
                    );
                }
            }
            let lost = security_losses(&prev, &now);
            if !lost.is_empty() {
                raise_telemetry_loss(&posture, &lost);
            }
            prev = now;
            debug!(total = total(), "ring-drop sample");
        }
    });
    bindings
}

/// The journal's line for a growth of counter `slot`. The review of #565
/// (F4): every counter was "events DROPPED … lost", but two count no lost
/// event: `held_load_unsigned` counts window loads REFUSED (fail closed: the
/// ring had no room for their record; retry the load) and
/// `minor_denial_rate` records held back by their own budget (every one of
/// those operations was refused, its count is the record).
pub fn drop_warning(slot: usize) -> &'static str {
    match u32::try_from(slot) {
        Ok(ring_slot::HELD_LOAD_UNSIGNED) => {
            "trusted-installer window loads REFUSED — the fs_protect ring had no room for their \
             record (fail closed: the program is held, not handed out; retry the load); no \
             event was lost"
        }
        Ok(ring_slot::MINOR_DENIAL_RATE) => {
            "non-decisive refusals' records held back by their per-CPU budget — every one was \
             refused; the count is their record"
        }
        // the mini-hunt of #565 (F4): the other budgets hold records back
        // before the ring — the consumer did not fall behind
        Ok(
            ring_slot::DNS_RATE
            | ring_slot::LISTEN_RATE
            | ring_slot::IOURING_RATE
            | ring_slot::TASK_DENIAL_RATE
            | ring_slot::INBOUND_RATE
            | ring_slot::DNS_ANSWER_RATE
            | ring_slot::TLS_RATE
            | ring_slot::DENIAL_RATE,
        ) => {
            "records over their budget HELD BACK before the ring, not recorded — the consumer did \
             not fall behind; a refusal or decision still applied"
        }
        Ok(ring_slot::FORK_RECORD_LOST) => {
            "fork-parent records evicted under a flood of forks — those execs' fork parent is \
             not known (the decisions that need it fail closed)"
        }
        Ok(ring_slot::PROTECTED_FREE) => {
            "reports of destroyed protected inodes lost — their entries stay until the agent's \
             next start (a new file given such a number can be refused); nothing is unprotected"
        }
        Ok(ring_slot::FIM_DIRTY_FULL) => {
            "write markers the kernel could not store (its map full) — those closes emit no \
             Modified record"
        }
        _ => {
            "ring-buffer events DROPPED — the consumer fell behind; events of this sensor were lost"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The review of #565 (F4): a growth of `held_load_unsigned` was logged
    /// as "events DROPPED … lost" — it counts loads REFUSED (fail closed),
    /// no event lost; nor is `minor_denial_rate` a loss. Every other
    /// counter keeps the loss line.
    #[test]
    fn the_held_load_unsigned_warning_says_refused_not_lost() {
        let held = drop_warning(ring_slot::HELD_LOAD_UNSIGNED as usize);
        assert!(
            held.contains("REFUSED") && held.contains("retry the load"),
            "{held}"
        );
        assert!(
            !held.contains("were lost") && !held.contains("DROPPED"),
            "{held}"
        );
        let minor = drop_warning(ring_slot::MINOR_DENIAL_RATE as usize);
        assert!(
            minor.contains("refused") && !minor.contains("were lost"),
            "{minor}"
        );
        // a ring that overflowed lost events
        for slot in [ring_slot::FS_PROTECT, ring_slot::EXEC, ring_slot::BPF] {
            assert!(drop_warning(slot as usize).contains("were lost"), "{slot}");
        }
        assert!(drop_warning(usize::MAX).contains("were lost"));
        // the mini-hunt: a budget held records back before the ring, the
        // consumer did not fall behind
        for slot in [
            ring_slot::DENIAL_RATE,
            ring_slot::TASK_DENIAL_RATE,
            ring_slot::DNS_RATE,
            ring_slot::TLS_RATE,
        ] {
            let l = drop_warning(slot as usize);
            assert!(
                l.contains("HELD BACK") && !l.contains("fell behind;"),
                "{slot}: {l}"
            );
        }
        assert!(drop_warning(ring_slot::FORK_RECORD_LOST as usize).contains("fork parent"));
        assert!(drop_warning(ring_slot::FIM_DIRTY_FULL as usize).contains("Modified"));
        assert!(drop_warning(ring_slot::PROTECTED_FREE as usize).contains("entries stay"));
    }

    /// Review of #495, D3: a DNS pump's loss watch — the first read is the
    /// base, a growth or an unreadable counter is a loss, a steady one none;
    /// no map, no watch.
    #[test]
    fn a_loss_watch_sees_growth_and_unreadable_counters() {
        let mut w = LossWatch::none();
        assert!(w.grew(), "no map: no evidence of no loss (R3)");
        assert!(w.grew(), "every pass");
        assert!(!w.grew_to(Some(5)), "the base");
        assert!(!w.grew_to(Some(5)));
        assert!(w.grew_to(Some(6)));
        assert!(!w.grew_to(Some(6)));
        assert!(w.grew_to(None), "unreadable: no evidence of none");
        assert!(!w.grew_to(Some(6)));
        // a watch from counters that were not installed: a loss each pass
        let mut w = RingDrops::default().loss_watch(&[1, 2]);
        assert!(w.grew());
    }

    #[test]
    fn snapshot_names_match_slots_and_nonzero_filters() {
        let s = snapshot();
        assert_eq!(s.len(), RING_DROP_SLOTS as usize);
        assert_eq!(s[0].0, "exec");
        assert_eq!(s[10].0, "dns");
        assert_eq!(s[15].0, "fim_dirty_full");
        assert_eq!(s[17].0, "io_uring_rate");
        assert_eq!(s[18].0, "task_denial_rate");
        // totals start at zero in a fresh process
        assert!(snapshot_nonzero().is_empty());
        assert_eq!(total(), 0);
    }

    /// External audit SNS-009: an unreadable slot keeps its previous total
    /// (it was read as zero), and reads again once the map answers.
    #[test]
    fn read_error_keeps_previous_total() {
        let mut failing = vec![false; 3];
        let prev = [10, 20, 30];
        let cur = merge_sample(&prev, &[Some(12), None, Some(30)], &mut failing);
        assert_eq!(cur, vec![12, 20, 30]);
        assert_eq!(failing, vec![false, true, false]);
        let next = merge_sample(&cur, &[Some(12), Some(25), Some(31)], &mut failing);
        assert_eq!(next, vec![12, 25, 31]);
        assert_eq!(failing, vec![false, false, false]);
    }

    /// External audit SNS-009: only a security ring above the threshold
    /// within one sample counts as telemetry loss.
    #[test]
    fn security_ring_losses_above_threshold_only() {
        let slots = RING_DROP_SLOTS as usize;
        let prev = vec![100u64; slots];
        let mut cur = prev.clone();
        cur[ring_slot::EXEC as usize] += TELEMETRY_LOSS_THRESHOLD + 1;
        cur[ring_slot::FS_PROTECT as usize] += TELEMETRY_LOSS_THRESHOLD;
        cur[ring_slot::DNS as usize] += 10_000;
        assert_eq!(
            security_losses(&prev, &cur),
            vec![("exec", TELEMETRY_LOSS_THRESHOLD + 1)]
        );
        assert!(security_losses(&prev, &prev).is_empty());
    }

    /// External audit EBPF-017: task denials held back over the kernel's
    /// budget are a security loss, like a full `fs_protect` ring.
    #[test]
    fn task_denials_over_budget_are_a_security_loss() {
        let slots = RING_DROP_SLOTS as usize;
        let prev = vec![0u64; slots];
        let mut cur = prev.clone();
        cur[ring_slot::TASK_DENIAL_RATE as usize] = 4_500;
        assert_eq!(
            security_losses(&prev, &cur),
            vec![("task_denial_rate", 4_500)]
        );
    }

    /// Lot 293 (external bug hunt BUG37): the per-attempt refusals held
    /// back over their budget are a security loss too.
    #[test]
    fn attempt_denials_over_budget_are_a_security_loss() {
        let slots = RING_DROP_SLOTS as usize;
        let prev = vec![0u64; slots];
        let mut cur = prev.clone();
        cur[ring_slot::DENIAL_RATE as usize] = 200;
        assert_eq!(security_losses(&prev, &cur), vec![("denial_rate", 200)]);
    }

    /// Lot 318 (the review of #545, F1): one decisive refusal held back is a
    /// loss — the decisive budgets are theirs alone, a drop there is an
    /// attack's burst; and (F7) the non-decisive refusals held back are
    /// never one: an administrator's `bpftool map list` (about 150 refused
    /// handles on one CPU, 100 past the budget) or a monitoring agent that
    /// lists the BPF objects every second raises no `TelemetryLoss`.
    #[test]
    fn a_decisive_drop_is_a_loss_and_a_bpftool_listing_is_not() {
        let slots = RING_DROP_SLOTS as usize;
        let prev = vec![0u64; slots];
        let mut cur = prev.clone();
        cur[ring_slot::DENIAL_RATE as usize] = 1;
        assert_eq!(security_losses(&prev, &cur), vec![("denial_rate", 1)]);
        let mut cur = prev.clone();
        cur[ring_slot::TASK_DENIAL_RATE as usize] = 1;
        assert_eq!(security_losses(&prev, &cur), vec![("task_denial_rate", 1)]);
        let mut cur = prev.clone();
        for n in [100, 1_500, 1_000_000] {
            cur[ring_slot::MINOR_DENIAL_RATE as usize] = n;
            assert!(security_losses(&prev, &cur).is_empty(), "{n}");
        }
        assert!(!SECURITY_RINGS.contains(&ring_slot::MINOR_DENIAL_RATE));
        // lot 356: a window's held load refused for want of room for its
        // record hid nothing (the program was never handed out); the lost
        // reservation is the security ring's
        let mut cur = prev.clone();
        cur[ring_slot::HELD_LOAD_UNSIGNED as usize] = 5;
        assert!(security_losses(&prev, &cur).is_empty());
        assert!(!SECURITY_RINGS.contains(&ring_slot::HELD_LOAD_UNSIGNED));
        assert!(SECURITY_RINGS.contains(&ring_slot::FS_PROTECT));
        // another security ring keeps its threshold
        let mut cur = prev.clone();
        cur[ring_slot::FS_PROTECT as usize] = TELEMETRY_LOSS_THRESHOLD;
        assert!(security_losses(&prev, &cur).is_empty());
    }

    fn fake_proc(root: &std::path::Path, pid: u32, euid: u32, exe: &str, cmdline: &[&str]) {
        let d = root.join(pid.to_string());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("status"),
            format!("Name:\tx\nUid:\t{euid}\t{euid}\t{euid}\t{euid}\n"),
        )
        .unwrap();
        std::os::unix::fs::symlink(exe, d.join("exe")).unwrap();
        let mut c = cmdline.join("\0").into_bytes();
        c.push(0);
        std::fs::write(d.join("cmdline"), c).unwrap();
    }

    /// Lot 310 (the review of #539, finding 8): an interpreter unlinked by
    /// an upgrade is still the interpreter its path names; a file merely
    /// named `x (deleted)` keeps its name; an empty argument is one.
    #[test]
    fn an_unlinked_interpreter_is_still_one_and_empty_arguments_count() {
        use std::path::PathBuf;
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(
            executed_path(p("/usr/bin/python3.12 (deleted)"), true),
            p("/usr/bin/python3.12")
        );
        assert_eq!(
            executed_path(p("/opt/x (deleted)"), false),
            p("/opt/x (deleted)")
        );
        assert_eq!(executed_path(p("/usr/bin/dnf"), false), p("/usr/bin/dnf"));
        assert_eq!(
            argv_of(b"python3\0-W\0\0/tmp/evil.py\0/usr/bin/dnf\0"),
            ["python3", "-W", "", "/tmp/evil.py", "/usr/bin/dnf"]
        );
        assert!(argv_of(b"").is_empty());
        // a running process whose image was unlinked: its link count tells it
        let tmp = tempfile::TempDir::new().unwrap();
        let copy = tmp.path().join("python3.12");
        std::fs::copy("/bin/sh", &copy).unwrap();
        // another test's fork may hold the copy's write descriptor until
        // its exec (the parallel harness): `ETXTBSY` for a moment
        let mut child = (0..200)
            .find_map(|_| {
                match std::process::Command::new(&copy)
                    .args(["-c", "sleep 5; :"])
                    .spawn()
                {
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        None
                    }
                    other => Some(other.unwrap()),
                }
            })
            .expect("the copy runs");
        // its exec done: its image is the copy
        for _ in 0..500 {
            if std::fs::read_link(format!("/proc/{}/exe", child.id())).is_ok_and(|l| l == copy) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::fs::remove_file(&copy).unwrap();
        let got = image_path(&PathBuf::from(format!("/proc/{}", child.id())));
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(got, copy);
    }

    /// External audit SNS-009: a root package manager opens the exemption;
    /// the same binary run by a user does not.
    #[test]
    fn package_transaction_needs_a_root_package_manager() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        fake_proc(root, 100, 1000, "/usr/bin/dpkg", &["dpkg", "-l"]);
        fake_proc(root, 101, 0, "/usr/bin/bash", &["bash"]);
        std::fs::create_dir(root.join("self")).unwrap();
        assert!(!package_transaction_running(root));

        // lot 310: what the interpreter runs, by its table — not the
        // cmdline's second word of any executable, nor an inline program's
        fake_proc(root, 103, 0, "/usr/bin/cat", &["cat", "/usr/bin/dnf"]);
        // lot 310 (finding 8): an empty argument shifts nothing
        fake_proc(
            root,
            106,
            0,
            "/usr/bin/python3.12",
            &["python3", "-W", "", "/tmp/evil.py", "/usr/bin/dnf"],
        );
        fake_proc(
            root,
            105,
            0,
            "/usr/bin/python3.12",
            &["python3", "-Z", "/usr/bin/dnf"],
        );
        fake_proc(
            root,
            104,
            0,
            "/usr/bin/python3.12",
            &["python3", "-c", "x", "/usr/bin/dnf"],
        );
        assert!(!package_transaction_running(root));
        fake_proc(
            root,
            102,
            0,
            "/usr/bin/python3.12",
            &["/usr/bin/python3", "-E", "/usr/bin/unattended-upgrade"],
        );
        assert!(package_transaction_running(root));

        let tmp2 = tempfile::TempDir::new().unwrap();
        fake_proc(
            tmp2.path(),
            200,
            0,
            "/usr/bin/dpkg",
            &["/usr/bin/dpkg", "--configure", "-a"],
        );
        assert!(package_transaction_running(tmp2.path()));
    }
}
