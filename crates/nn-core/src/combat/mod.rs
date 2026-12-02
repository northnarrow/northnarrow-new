//! COMBAT graduated active-response ladder.
//!
//! ## Why this exists
//!
//! In V1, reaching `PostureKind::Combat` fired a single fire-and-forget
//! hook that ran `NetworkIsolator::engage()` — an immediate, host-wide
//! iptables/ip6tables DROP. A single (now multi-signal, post-BUG-032)
//! escalation cut the box off the network with no intermediate action.
//! That made COMBAT *dangerous*: a benign-but-anomalous burst could
//! isolate a healthy host, and the operator was blinded the moment it
//! happened.
//!
//! This module reframes COMBAT as **"enter active-response mode"**, not
//! "isolate". Reaching COMBAT engages a three-stage ladder; isolation is
//! the **last resort**, taken only when the threat cannot be contained at
//! the process level:
//!
//! 1. [`CombatStage::Investigate`] — network stays **up**. Identify the
//!    offending process(es), begin evidence capture, and apply a
//!    *surgical* per-PID egress block (so a real threat cannot exfiltrate
//!    while we analyse, without the full lockout — the host's management
//!    and evidence channels stay open). Time-bound: a deadline advances
//!    to NEUTRALIZE; an actively-exfiltrating/spreading threat *jumps
//!    ahead* immediately (the investigate window is never an exploitable
//!    free pass).
//! 2. [`CombatStage::Neutralize`] — kill + quarantine the offending
//!    process(es) and verify they are gone / not respawning. No network
//!    isolation. If neutralization is confirmed, the threat is contained
//!    without ever cutting the host off.
//! 3. [`CombatStage::Isolate`] — **only** if neutralization fails
//!    (unkillable, respawning, kernel-level, otherwise uncontainable):
//!    the existing full network isolation (the agent's
//!    `anti_tamper::network_isolate::NetworkIsolator::engage`),
//!    released via the same Ed25519 admin-key path as today. By this
//!    point the dossier is already captured and emitted, so isolation
//!    does not blind the operator.
//!
//! ## Shape
//!
//! The ladder is a small state machine ([`LadderState`]) behind a
//! [`parking_lot::Mutex`], driven from three places in `main.rs`:
//!
//! - [`CombatLadder::engage`] — on the non-Combat → Combat edge, from
//!   the posture's combat-entry hook (detector-driven and admin-forced
//!   COMBAT alike), with the [`CombatEntry`] the posture built: the cause
//!   and the process the event names. The first call opens the episode
//!   with them (lab PR 245); a later one, while the episode runs, adds the
//!   process it names — signed as an addition — and leaves the episode's
//!   cause as it was.
//! - [`CombatLadder::observe`] — every event while engaged, for the
//!   jump-ahead check (active exfil / lateral spread by an offender).
//! - [`CombatLadder::tick`] — a fast heartbeat that advances the
//!   time-bound INVESTIGATE deadline.
//!
//! The two side-effecting dependencies are injected as trait objects
//! ([`CombatActuator`], [`LadderEvidence`]) so the stage logic is unit
//! tested deterministically without touching the real kill / nftables /
//! iptables / audit machinery. The production wiring is the agent's
//! actuator (`SystemActuator`) and host-critical guard
//! (`SystemProtectedProcs`), and the signed audit log
//! ([`evidence::AuditEvidence`]); `main.rs` constructs the trio.
//!
//! ## Where it runs (R08c, lab PR 252)
//!
//! The ladder moved from the agent to nn-core with its evidence, the
//! actuator's and the guard's traits and the outcomes they report: the
//! policy of the graduated response, no OS call. What it holds of an
//! offender is its host's capture of the process ([`host::CombatHost`]:
//! the agent's `LinuxHost` captures it by a pidfd and its start,
//! `response::proc_ref::ProcRef`), so the ladder's types take the host as
//! a type parameter; the agent names them on its host (`combat.rs`). The
//! production actuator, the production guard (`/proc`) and the stale
//! chain's compatibility line stay in the agent for nn-linux (R09).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tracing::{info, warn};

use nn_model::Event;
use nn_model::posture_types::TriggerType;

use crate::anti_tamper::network_isolate::FamilyOutcome;
use crate::posture::{CombatCause, CombatEntry};

pub mod actuator;
pub mod evidence;
pub mod host;
pub mod offender;
pub mod protected;
pub mod reconcile;

#[cfg(test)]
mod tests;

pub use actuator::{
    CombatActuator, Containment, IsolateOutcome, NeutralizeOutcome, NeutralizeReport,
    OffenderOutcome, SoftBlock,
};
pub use evidence::{
    ActionOutcome, Addition, AuditEvidence, EvidenceCounts, LadderEvidence, OutcomeResult,
    StageTransition, Unrecorded,
};
pub use host::{Capture, CombatHost};
pub use offender::{OffenderId, ProcFacts, Via};
pub use protected::{NoProtectedProcs, ProtectedProcs, ProtectedReason};

/// The active-response stage WITHIN COMBAT posture. Ordered by
/// invasiveness (`Investigate < Neutralize < Isolate`); the ladder only
/// ever advances upward within an episode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CombatStage {
    /// Network up. Capture evidence + surgical per-PID soft egress.
    Investigate,
    /// Kill + quarantine the offending process(es); verify contained.
    Neutralize,
    /// Last resort: full network isolation (admin-key release).
    Isolate,
}

impl CombatStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            CombatStage::Investigate => "INVESTIGATE",
            CombatStage::Neutralize => "NEUTRALIZE",
            CombatStage::Isolate => "ISOLATE",
        }
    }
}

impl core::fmt::Display for CombatStage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tunables for the ladder. Production reads these from `main.rs`; tests
/// use a short window so the deadline path is cheap to exercise.
#[derive(Debug, Clone, Copy)]
pub struct LadderConfig {
    /// How long STAGE 1 INVESTIGATE runs before the deadline advances to
    /// NEUTRALIZE absent a jump-ahead. Bounded so the investigate window
    /// can never become an indefinite free pass for a slow threat.
    pub investigate_window: Duration,
    /// External audit CMB-014: the INVESTIGATE window of an episode in
    /// which a soft egress block did not take effect — the offender is
    /// not contained while we analyse, so the analysis is shorter.
    pub failed_block_window: Duration,
    /// External audit CMB-011: the most processes attributed to one
    /// episode. A tree that grows past it is not containable process by
    /// process: the ladder escalates instead of attributing more.
    pub max_offenders: usize,
    /// Lab PR 217 (capability C17): ISOLATE attempts per episode. An
    /// attempt that leaves a family not isolated (read back) is retried
    /// until then; each attempt's outcome is signed.
    pub isolate_attempts: u32,
    /// Lab PR 217: the wait before the n-th retry is n times this.
    pub isolate_retry_after: Duration,
}

impl Default for LadderConfig {
    fn default() -> Self {
        Self {
            // 30 s: long enough to capture a dossier and correlate, short
            // enough that a contained-but-confirmed threat is neutralized
            // promptly. The jump-ahead path pre-empts this for an
            // actively-exfiltrating threat.
            investigate_window: Duration::from_secs(30),
            failed_block_window: Duration::from_secs(10),
            max_offenders: 1024,
            isolate_attempts: 3,
            isolate_retry_after: Duration::from_secs(5),
        }
    }
}

/// Live ladder state for one COMBAT episode. Only meaningful while
/// `engaged`; the timestamps are re-stamped on each `engage`/advance.
#[derive(Debug)]
struct LadderState<H: CombatHost> {
    engaged: bool,
    /// External audit CMB-012: bumped when an episode opens and at
    /// stand-down; the worker drops a queued step of another episode.
    episode: u64,
    stage: CombatStage,
    /// When the current `stage` was entered (drives the INVESTIGATE
    /// deadline). Monotonic — immune to wall-clock skew, like the posture
    /// FSM's own timers.
    stage_since: Instant,
    /// PIDs attributed to the threat this episode. Grows as `observe`
    /// sees the offender spawn children (lateral spread), up to
    /// [`LadderConfig::max_offenders`]. External audit CMB-004: each one
    /// captured (pidfd + start time) when it was attributed — the actions
    /// reach that process, never a later holder of its PID. Lab PR 245:
    /// with what identified it then, for the signed rows.
    offenders: BTreeMap<u32, Attributed<H>>,
    /// External audit CMB-010: the processes the actuator reported
    /// blocked this episode — the only ones the stand-down releases.
    blocked: BTreeMap<u32, Arc<H::Proc>>,
    /// External audit CMB-014: a soft egress block of this episode did
    /// not take effect (the shorter window applies).
    block_failed: bool,
    /// External audit CMB-011: the offender set reached its cap.
    attribution_capped: bool,
    /// A stage advance is queued and has not started: the tick and the
    /// jump-ahead do not queue another.
    drive_queued: bool,
    /// Lab PR 245: why the episode opened — the posture's trigger and the
    /// evidence it cites, or a forced COMBAT. Set when the episode opens,
    /// never changed by a later entry (telemetry / audit only).
    cause: Option<Arc<CombatCause>>,
    /// Lab PR 217 (capability C17): where STAGE 3 stands. It was a flag
    /// set before the isolation ran, so a failed one counted as done and
    /// was never retried; it now follows the read-back outcome.
    isolation: Isolation,
    /// Set once a NEUTRALIZE attempt has run, so a repeat advance does
    /// not re-kill (the decision to escalate to ISOLATE is taken from
    /// that one attempt's outcome).
    neutralize_attempted: bool,
    /// Lot M19 (the review of #678, P1-1): the offenders a NEUTRALIZE
    /// spared as processes that never escalate (the system daemons).
    /// Sparing only them does not use up the episode's NEUTRALIZE: the
    /// episode goes back to INVESTIGATE, and the tick drives a NEUTRALIZE
    /// again only for an offender outside them — opened as `dpkg`, an
    /// episode still kills the ordinary process that acts next. Their own
    /// connects and spawns drive no jump-ahead either (the re-check of
    /// #678, NEW-1): a spared daemon gets INVESTIGATE at most. A PID
    /// attributed afresh (another process) leaves the set.
    daemons_spared: BTreeSet<u32>,
    /// External audit POS-001: why the ladder wanted to isolate when the
    /// isolation gate was closed. The tick retries once the gate opens
    /// (the posture locked COMBAT on later evidence).
    isolation_deferred: Option<String>,
}

impl<H: CombatHost> LadderState<H> {
    fn idle(now: Instant, episode: u64) -> Self {
        Self {
            engaged: false,
            episode,
            stage: CombatStage::Investigate,
            stage_since: now,
            offenders: BTreeMap::new(),
            blocked: BTreeMap::new(),
            block_failed: false,
            attribution_capped: false,
            drive_queued: false,
            cause: None,
            isolation: Isolation::Idle,
            neutralize_attempted: false,
            daemons_spared: BTreeSet::new(),
            isolation_deferred: None,
        }
    }

    /// Lot M19 (the lab VM gate of #678): the episode's offenders are all
    /// daemons a NEUTRALIZE spared — the INVESTIGATE deadline drives no
    /// NEUTRALIZE for them alone. Never an empty offender set: a forced
    /// COMBAT, or a trigger whose event named no process, keeps the full
    /// ladder (a NEUTRALIZE with no one to contain, then ISOLATE). The
    /// first version asked "any offender outside them", false on an empty
    /// set, and a forced COMBAT stood at INVESTIGATE for good.
    fn only_spared_daemons(&self) -> bool {
        !self.offenders.is_empty()
            && self
                .offenders
                .keys()
                .all(|p| self.daemons_spared.contains(p))
    }

    /// The INVESTIGATE window that applies to this episode.
    fn investigate_window(&self, cfg: &LadderConfig) -> Duration {
        if self.block_failed {
            cfg.investigate_window.min(cfg.failed_block_window)
        } else {
            cfg.investigate_window
        }
    }

    /// Lab PR 245: the episode's cause and offenders, for a row.
    fn named(&self) -> Named {
        Named {
            cause: self.cause.clone(),
            offenders: self.offenders.keys().copied().collect(),
            details: self.offenders.values().map(|a| Arc::clone(&a.id)).collect(),
        }
    }

    /// The trigger of the episode's cause.
    fn trigger(&self) -> Option<TriggerType> {
        self.cause.as_ref().and_then(|c| c.trigger())
    }
}

/// External audit CMB-004 / lab PR 245: an attributed process — the
/// capture the actions reach it through, and what identified it when it
/// was attributed (the signed rows' `offender_details`).
#[derive(Debug)]
struct Attributed<H: CombatHost> {
    proc: Arc<H::Proc>,
    id: Arc<OffenderId>,
}

/// R08c (lab PR 252): what `derive(Clone)` made, without asking the host's
/// capture to be `Clone` (only its `Arc` is cloned).
impl<H: CombatHost> Clone for Attributed<H> {
    fn clone(&self) -> Self {
        Self {
            proc: Arc::clone(&self.proc),
            id: Arc::clone(&self.id),
        }
    }
}

/// Lab PR 245: who and why, as the state holds them when a step is
/// decided — what every `combat_stage` row names.
#[derive(Debug, Clone)]
struct Named {
    cause: Option<Arc<CombatCause>>,
    offenders: Vec<u32>,
    details: Vec<Arc<OffenderId>>,
}

impl Named {
    fn trigger(&self) -> Option<TriggerType> {
        self.cause.as_ref().and_then(|c| c.trigger())
    }

    /// The transition `from` → `to` for `reason`.
    fn transition(
        self,
        from: Option<CombatStage>,
        to: CombatStage,
        reason: String,
    ) -> StageTransition {
        StageTransition {
            from,
            to,
            cause: self.cause,
            offenders: self.offenders,
            details: self.details,
            added: None,
            reason,
        }
    }
}

/// Lab PR 217 (capability C17): STAGE 3's progress within an episode. The
/// stage reads ISOLATE only once an attempt isolated the host (IPv4 read
/// back), never before the attempt ran.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Isolation {
    /// Not attempted this episode (a refusal by the gate leaves it here).
    Idle,
    /// Attempt `n` is running.
    Running(u32),
    /// The last of `attempts` left a family not isolated (`why`); the tick
    /// retries at `retry_at`, `None` once the attempts are used up.
    Failed {
        attempts: u32,
        retry_at: Option<Instant>,
        why: String,
    },
    /// Every family that can be isolated on this host is.
    Done,
    /// Not applied, and no attempt would change it: detect-only, or no
    /// isolator in this build.
    NotApplied,
}

/// Internal: the side effects a stage transition must perform once the
/// state lock has been released. Computed under the lock (which mutates
/// the stage flags atomically), then executed WITHOUT the lock so a
/// blocking kill / iptables / audit shell-out never serialises against a
/// concurrent `current_stage()` reader or the other driver task.
enum LadderStep<H: CombatHost> {
    /// Already at/past the target (or not engaged) — nothing to do.
    None,
    Neutralize {
        from: CombatStage,
        named: Named,
        /// The attributed processes (external audit CMB-004).
        refs: Vec<Arc<H::Proc>>,
    },
    /// External audit POS-001: ISOLATE was due but the gate is closed.
    IsolationRefused { from: CombatStage, named: Named },
    Isolate {
        from: CombatStage,
        named: Named,
        /// Lab PR 217: which attempt this is (1 = the decision itself).
        attempt: u32,
        episode: u64,
    },
}

/// The ladder's decisions and the side effects that carry them out.
struct Inner<H: CombatHost> {
    state: Mutex<LadderState<H>>,
    actuator: Box<dyn CombatActuator<H>>,
    evidence: Box<dyn LadderEvidence>,
    /// Host-critical process guard. Consulted before every per-PID action
    /// so the ladder never kills / net-cuts PID 1, the agent, its
    /// watchdog, or the SSH service — it skips + logs them and escalates
    /// to ISOLATE instead. See [`protected`].
    protected: Box<dyn ProtectedProcs>,
    cfg: LadderConfig,
    /// External audit POS-001 (NN-AUD-002): whether ISOLATE may run.
    /// Production asks the posture whether COMBAT is locked — reached on
    /// evidence an unprivileged user cannot produce, or forced by an
    /// administrator. On heuristics alone the ladder stops at the process
    /// level. Default: always (tests, callers without a posture).
    isolation_gate: Box<dyn Fn() -> bool + Send + Sync>,
    /// Lab PR 222: told the processes a NEUTRALIZE contained (killed and
    /// verified gone) — the copy-on-first-write guard restores what a
    /// ransomware tree among them rewrote. Runs on the ladder's worker
    /// after the kill; must not block (the guard spawns its own thread).
    neutralize_hook: Option<NeutralizeHook<H>>,
    /// Review of #482: where the ladder signs a degradation (its worker
    /// missing, a step lost). Default: logged only.
    report: crate::supervised::Report,
}

/// Lab PR 222: see [`Inner::neutralize_hook`]. R08c (lab PR 252): the
/// processes are the host's captures.
pub type NeutralizeHook<H> = Box<dyn Fn(&[Arc<<H as CombatHost>::Proc>]) + Send + Sync>;

/// A side effect of the ladder, run in order by [`Runner`].
enum Job<H: CombatHost> {
    /// An episode opened: soft-block its offenders, record INVESTIGATE.
    Investigate {
        episode: u64,
        offenders: Vec<Attributed<H>>,
        cause: Arc<CombatCause>,
    },
    /// Soft-block an offender attributed later in the episode (lateral
    /// spread).
    SoftBlock { episode: u64, target: Attributed<H> },
    /// Lab PR 245: a later COMBAT entry named another process while the
    /// episode ran (`by`: that entry's cause) — soft-block it and sign the
    /// addition; the episode's cause stays.
    Added {
        episode: u64,
        target: Attributed<H>,
        by: Arc<CombatCause>,
    },
    /// Advance the episode to `target` (decided again when it runs).
    Drive {
        episode: u64,
        target: CombatStage,
        now: Instant,
        reason: String,
    },
    /// Release what the closed episode blocked; `done` is told once the
    /// release ran (every earlier job ran before it).
    StandDown {
        from: CombatStage,
        blocked: Vec<Arc<H::Proc>>,
        done: Option<std::sync::mpsc::SyncSender<()>>,
    },
}

/// How jobs run: in the caller (unit tests only: a ladder built without
/// [`CombatLadder::with_worker`]) or on the ladder's worker thread. Review
/// of #482: a worker that cannot start, or ended, is never replaced by the
/// caller — the caller is the decision thread, whose filter refuses the
/// steps' kills and chain writes — its steps wait in its queue, a signed
/// degradation says so, and the tick starts it again
/// ([`crate::supervised::Supervised`]).
enum Runner<H: CombatHost> {
    Inline,
    Worker(
        std::sync::mpsc::SyncSender<Job<H>>,
        Arc<crate::supervised::Supervised<Job<H>>>,
    ),
}

/// Jobs waiting for the worker. An episode queues at most one job per
/// attributed offender plus a few stage advances.
const QUEUE_DEPTH: usize = 4096;

/// The graduated active-response controller. Cheap to share (`Arc` it in
/// `main.rs`); all methods take `&self` and lock internally.
///
/// External audit CMB-007: the decisions are taken under the state lock
/// in the caller (the event loop, the tick, the posture hooks); their
/// side effects — `nft`, cgroup writes, kills with their verification,
/// quarantine, iptables, the signed audit entries — run in order on one
/// worker thread ([`CombatLadder::with_worker`]). A NEUTRALIZE of a large
/// tree no longer stops the event loop, and the two drivers and the
/// stand-down are serialised by the queue (CMB-012).
pub struct CombatLadder<H: CombatHost> {
    inner: Arc<Inner<H>>,
    runner: Runner<H>,
}

impl<H: CombatHost> CombatLadder<H> {
    pub fn new(
        actuator: Box<dyn CombatActuator<H>>,
        evidence: Box<dyn LadderEvidence>,
        protected: Box<dyn ProtectedProcs>,
        cfg: LadderConfig,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(LadderState::idle(Instant::now(), 0)),
                actuator,
                evidence,
                protected,
                cfg,
                isolation_gate: Box::new(|| true),
                neutralize_hook: None,
                report: crate::supervised::log_only(),
            }),
            runner: Runner::Inline,
        }
    }

    /// External audit POS-001: ISOLATE runs only while `gate` says so.
    /// Call before [`Self::with_worker`].
    pub fn with_isolation_gate(mut self, gate: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        match Arc::get_mut(&mut self.inner) {
            Some(inner) => inner.isolation_gate = Box::new(gate),
            None => warn!(
                target: "combat.ladder",
                "isolation gate set after the worker started — ignored"
            ),
        }
        self
    }

    /// Lab PR 222: tell `hook` which processes each NEUTRALIZE contained.
    /// Call before [`Self::with_worker`].
    pub fn with_neutralize_hook(mut self, hook: NeutralizeHook<H>) -> Self {
        match Arc::get_mut(&mut self.inner) {
            Some(inner) => inner.neutralize_hook = Some(hook),
            None => warn!(
                target: "combat.ladder",
                "neutralize hook set after the worker started — ignored"
            ),
        }
        self
    }

    /// Review of #482: sign the ladder's degradations with `report`
    /// (`source`, `detail`). Call before [`Self::with_worker`].
    pub fn with_degradation_report(mut self, report: crate::supervised::Report) -> Self {
        match Arc::get_mut(&mut self.inner) {
            Some(inner) => inner.report = report,
            None => warn!(
                target: "combat.ladder",
                "degradation report set after the worker started — ignored"
            ),
        }
        self
    }

    /// External audit CMB-007: run the side effects on a worker thread of
    /// their own. Without it (unit tests) they run in the caller. Review
    /// of #482: a worker that cannot start leaves them queued for it — a
    /// signed degradation (`combat_ladder`), the tick starts it again —
    /// never on the caller.
    pub fn with_worker(self) -> Self {
        self.with_worker_spawned_by(crate::supervised::spawn_named())
    }

    /// [`Self::with_worker`] with the tests' start.
    pub(crate) fn with_worker_spawned_by(mut self, spawn: crate::supervised::Spawn) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Job<H>>(QUEUE_DEPTH);
        let inner = Arc::clone(&self.inner);
        let report = Arc::clone(&self.inner.report);
        let worker = crate::supervised::Supervised::new(
            "nn-combat-ladder",
            "combat_ladder",
            rx,
            move |job| inner.run(job),
        )
        .reporting(report)
        .spawning(spawn);
        worker.ensure_running();
        self.runner = Runner::Worker(tx, Arc::new(worker));
        self
    }

    /// Current stage if a COMBAT episode is active, else `None`. Surfaced
    /// for `nn-admin status` and used by tests. With the worker, the
    /// stage is the decided one; its side effects may still be queued —
    /// except ISOLATE, which the stage reads only once an isolation was
    /// read back in place (lab PR 217).
    pub fn current_stage(&self) -> Option<CombatStage> {
        let s = self.inner.state.lock();
        if s.engaged { Some(s.stage) } else { None }
    }

    /// External audit CMB-027: the stage transitions the signed audit log
    /// did not get when they happened, for `nn-admin status`.
    pub fn evidence_counts(&self) -> EvidenceCounts {
        self.inner.evidence.counts()
    }

    /// Snapshot of the offender PID set (test/telemetry helper).
    pub fn offenders(&self) -> Vec<u32> {
        self.inner.state.lock().offenders.keys().copied().collect()
    }

    /// Hand `job` to the runner. A full queue drops a soft block or a
    /// stage advance (the tick queues the advance again); an episode
    /// opening or a stand-down waits for room.
    fn dispatch(&self, job: Job<H>) {
        let (tx, worker) = match &self.runner {
            Runner::Inline => return self.inner.run(job),
            Runner::Worker(tx, worker) => (tx, worker),
        };
        // Lab PR 245: an addition is evidence of its own, not a step the
        // tick queues again. Review of #482: with no worker running, no
        // caller waits for room (the queue keeps what fits for its start).
        let must_run = matches!(
            job,
            Job::Investigate { .. } | Job::Added { .. } | Job::StandDown { .. }
        ) && worker.running();
        let res = if must_run {
            tx.send(job)
                .map_err(|e| std::sync::mpsc::TrySendError::Disconnected(e.0))
        } else {
            tx.try_send(job)
        };
        match res {
            Ok(()) => {}
            Err(std::sync::mpsc::TrySendError::Full(job)) => {
                if let Job::Drive { .. } = job {
                    self.inner.state.lock().drive_queued = false;
                }
                warn!(
                    target: "combat.ladder",
                    "COMBAT: the ladder's queue is full — a step was dropped (an advance is queued again by the tick)"
                );
                if !worker.running() {
                    (self.inner.report)(
                        "combat_ladder",
                        "the ladder's queue is full and its worker is not running: a step was \
                         dropped",
                    );
                }
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => tracing::error!(
                target: "combat.ladder",
                "COMBAT: the ladder worker is gone — step not run"
            ),
        }
    }

    /// Queue an advance to `target` unless one is queued already.
    fn queue_drive(
        &self,
        s: &mut LadderState<H>,
        target: CombatStage,
        now: Instant,
        reason: &str,
    ) -> Option<Job<H>> {
        if s.drive_queued {
            return None;
        }
        s.drive_queued = true;
        Some(Job::Drive {
            episode: s.episode,
            target,
            now,
            reason: reason.to_string(),
        })
    }

    /// Capture the process `pid` names (external audit CMB-004;
    /// `start_ns` from its exec event, `seen_ns` the attributing event's
    /// time, 0 when unknown) with what identifies it now (lab PR 245).
    fn capture(&self, pid: u32, start_ns: u64, seen_ns: u64, via: Via) -> Attributed<H> {
        let proc = self.inner.actuator.identify(pid, start_ns, seen_ns);
        let facts = self.inner.actuator.describe(&proc);
        Attributed {
            id: Arc::new(OffenderId {
                pid: proc.pid(),
                start_ticks: proc.start_ticks(),
                start_ns: proc.start_ns(),
                seen_ns: proc.seen_ns(),
                facts,
                via,
            }),
            proc,
        }
    }

    /// Attribute `pid` to the episode, within the cap, capturing the
    /// process ([`Self::capture`]). `Ok(Some)` with the new offender;
    /// `Err` once the cap is reached (the first time only: `Err(true)`).
    fn attribute(
        &self,
        s: &mut LadderState<H>,
        pid: u32,
        start_ns: u64,
        seen_ns: u64,
        via: Via,
    ) -> Result<Option<Attributed<H>>, bool> {
        // External audit CMB-004: the PID of an offender that has exited
        // may name a new process by now — attributed afresh, in its place.
        let reused = match s.offenders.get(&pid) {
            Some(known) if self.inner.actuator.same_process(&known.proc, start_ns) => {
                return Ok(None);
            }
            known => known.is_some(),
        };
        if !reused && s.offenders.len() >= self.inner.cfg.max_offenders {
            let first = !s.attribution_capped;
            s.attribution_capped = true;
            return Err(first);
        }
        let target = self.capture(pid, start_ns, seen_ns, via);
        s.offenders.insert(pid, target.clone());
        // lot M19 (the re-check of #678, P3): the PID names another process
        // now — not the daemon a NEUTRALIZE spared
        s.daemons_spared.remove(&pid);
        Ok(Some(target))
    }

    /// External audit CMB-011: the step for a tree past the cap — not
    /// containable process by process. During INVESTIGATE, neutralize
    /// now; past it, ask for ISOLATE (through the gate).
    fn capped_step(&self, s: &mut LadderState<H>, now: Instant) -> Option<Job<H>> {
        let cap = self.inner.cfg.max_offenders;
        warn!(
            target: "combat.ladder",
            cap,
            "COMBAT: the offender tree grew past the attribution cap — not containable process by process"
        );
        if s.stage == CombatStage::Investigate {
            self.queue_drive(
                s,
                CombatStage::Neutralize,
                now,
                &format!("jump-ahead: offender tree past {cap} processes during INVESTIGATE"),
            )
        } else {
            // Not through `drive_queued`: an ISOLATE asked while a
            // NEUTRALIZE is queued still has to run after it.
            Some(Job::Drive {
                episode: s.episode,
                target: CombatStage::Isolate,
                now,
                reason: format!(
                    "offender tree past {cap} processes: not containable at the process level"
                ),
            })
        }
    }

    /// Enter active-response mode at STAGE 1 INVESTIGATE, from the
    /// posture's COMBAT entry.
    ///
    /// The first call opens the episode with the entry's cause and the
    /// process it names (lab PR 245: both are in the INVESTIGATE row and
    /// every later one): applies surgical soft egress, captures the
    /// initial dossier, and emits the INVESTIGATE audit entry. A call while
    /// the episode runs (a later COMBAT entry) adds the process it names,
    /// soft-egress-blocks it and signs the addition — with that entry's
    /// cause — and leaves the episode's cause as it was. Reaching COMBAT
    /// does NOT isolate the network here; that is STAGE 3 only.
    ///
    /// It was two calls: the context-free posture hook opened the episode
    /// (`engage(None, None)`) inside the posture's `observe`, before
    /// `process_event` named the offender and the trigger to
    /// `engage_with`, which by then only merged the offender — the trigger
    /// was lost, and the INVESTIGATE row named no offender.
    pub fn engage(&self, entry: &CombatEntry, now: Instant) {
        let job = {
            let mut s = self.inner.state.lock();
            if !s.engaged {
                let episode = s.episode + 1;
                *s = LadderState::idle(now, episode);
                s.engaged = true;
                s.stage = CombatStage::Investigate;
                s.stage_since = now;
                let cause = Arc::new(entry.cause.clone());
                s.cause = Some(Arc::clone(&cause));
                if let Some(p) = entry.offender {
                    let target = self.capture(p.pid, p.start_ns, p.seen_ns, Via::Entry);
                    s.offenders.insert(p.pid, target);
                }
                let offenders: Vec<Attributed<H>> = s.offenders.values().cloned().collect();
                info!(
                    target: "combat.ladder",
                    stage = %CombatStage::Investigate,
                    offenders = ?s.offenders.keys().collect::<Vec<_>>(),
                    trigger = ?s.trigger(),
                    cause = %cause.summary(),
                    "COMBAT: entered active-response mode — INVESTIGATE (network UP)"
                );
                Some(Job::Investigate {
                    episode,
                    offenders,
                    cause,
                })
            } else if let Some(p) = entry.offender {
                // Already engaged: a later COMBAT entry adds the process it
                // names (so the audit + any later NEUTRALIZE sees the full
                // set); the episode's cause is not replaced.
                match self.attribute(&mut s, p.pid, p.start_ns, p.seen_ns, Via::LaterEntry) {
                    Ok(Some(target)) => {
                        info!(
                            target: "combat.ladder",
                            pid = p.pid,
                            by = %entry.cause.summary(),
                            "COMBAT: additional offender attributed by a later COMBAT entry"
                        );
                        Some(Job::Added {
                            episode: s.episode,
                            target,
                            by: Arc::new(entry.cause.clone()),
                        })
                    }
                    Ok(None) | Err(false) => None,
                    Err(true) => self.capped_step(&mut s, now),
                }
            } else {
                info!(
                    target: "combat.ladder",
                    by = %entry.cause.summary(),
                    "COMBAT: entered again while an episode runs, naming no process — the episode \
                     goes on as it was"
                );
                None
            }
        };
        if let Some(job) = job {
            self.dispatch(job);
        }
    }

    /// Feed one event to the ladder for the jump-ahead check. Called for
    /// every event while engaged. If the offender is actively
    /// exfiltrating (outbound connect to a non-loopback destination) or
    /// spreading (spawning a child) DURING INVESTIGATE, the ladder
    /// advances immediately — the investigate window must never let a
    /// fast threat run free.
    pub fn observe(&self, event: &Event, now: Instant) {
        // Decide under the lock (attribute spread, evaluate jump-ahead);
        // the side effects are queued (external audit CMB-007).
        let job = {
            let mut s = self.inner.state.lock();
            if !s.engaged {
                None
            } else {
                // Lateral spread: an offender spawned a child → attribute it.
                let mut spread_child: Option<Attributed<H>> = None;
                // lot M19 (the re-check of #678, P3): a spared daemon's
                // child is attributed and judged, with no jump-ahead
                let mut spread_jumps = false;
                let mut capped = false;
                if let Event::ProcessSpawn {
                    pid,
                    ppid,
                    start_ns,
                    parent_start_ns,
                    timestamp_ns,
                    ..
                } = event
                {
                    // External audit CMB-004: the parent is the offender,
                    // not a process that took its PID after it exited.
                    let from_offender = s.offenders.get(ppid).is_some_and(|p| {
                        self.inner.actuator.same_process(&p.proc, *parent_start_ns)
                    });
                    if from_offender {
                        let via = Via::Spread { parent: *ppid };
                        match self.attribute(&mut s, *pid, *start_ns, *timestamp_ns, via) {
                            Ok(Some(target)) => {
                                spread_jumps = !s.daemons_spared.contains(ppid);
                                spread_child = Some(target);
                            }
                            Ok(None) | Err(false) => {}
                            Err(true) => capped = true,
                        }
                    }
                }
                // Active exfil: an offender opened an outbound connection
                // to a non-loopback destination. Lot M19 (the re-check of
                // #678, NEW-1): not a daemon a NEUTRALIZE spared — its
                // connects drove a NEUTRALIZE each, signed, all episode.
                let exfil = match event {
                    Event::TcpConnect {
                        pid,
                        family,
                        dst_addr,
                        ..
                    } => {
                        s.offenders
                            .get(pid)
                            .is_some_and(|r| self.inner.actuator.same_process(&r.proc, 0))
                            && !s.daemons_spared.contains(pid)
                            && !is_loopback(*family, dst_addr)
                    }
                    _ => false,
                };
                if capped {
                    self.capped_step(&mut s, now)
                } else if s.stage == CombatStage::Investigate && (spread_jumps || exfil) {
                    let reason = if exfil {
                        "jump-ahead: offender active exfiltration during INVESTIGATE"
                    } else {
                        "jump-ahead: offender spawning children (lateral spread) during INVESTIGATE"
                    };
                    // The child is attributed; the NEUTRALIZE kills the
                    // tree it belongs to.
                    self.queue_drive(&mut s, CombatStage::Neutralize, now, reason)
                } else {
                    // Spread after INVESTIGATE (already neutralizing /
                    // isolated), or a spared daemon's child during it:
                    // soft-egress the newly-attributed child.
                    spread_child.map(|target| Job::SoftBlock {
                        episode: s.episode,
                        target,
                    })
                }
            }
        };
        if let Some(job) = job {
            self.dispatch(job);
        }
    }

    /// Heartbeat: advance the time-bound INVESTIGATE deadline. A no-op
    /// unless engaged and the investigate window has elapsed.
    pub fn tick(&self, now: Instant) {
        // Review of #482: a worker that could not start, or ended, is
        // started again here — the tick runs on a runtime thread (the
        // core's capabilities), never on the decision thread
        if let Runner::Worker(_, worker) = &self.runner {
            worker.ensure_running();
        }
        let due = {
            let mut s = self.inner.state.lock();
            if s.engaged
                && s.stage == CombatStage::Investigate
                && now.saturating_duration_since(s.stage_since)
                    >= s.investigate_window(&self.inner.cfg)
                && !s.only_spared_daemons()
            {
                let reason = if s.block_failed {
                    "INVESTIGATE deadline elapsed (shortened: a soft egress block did not take effect) — proceed to NEUTRALIZE"
                } else {
                    "INVESTIGATE deadline elapsed — proceed to NEUTRALIZE"
                };
                self.queue_drive(&mut s, CombatStage::Neutralize, now, reason)
            } else {
                None
            }
        };
        if let Some(job) = due {
            self.dispatch(job);
        }
        // External audit POS-001: an isolation refused while COMBAT rested
        // on heuristics runs once the posture locks COMBAT. The gate is
        // asked without the ladder's lock (the posture's lock is never
        // taken under it).
        let deferred = {
            let s = self.inner.state.lock();
            if s.engaged && s.isolation == Isolation::Idle && !s.drive_queued {
                s.isolation_deferred.clone()
            } else {
                None
            }
        };
        if let Some(why) = deferred {
            if (self.inner.isolation_gate)() {
                let job = {
                    let mut s = self.inner.state.lock();
                    if s.engaged && s.isolation == Isolation::Idle {
                        self.queue_drive(
                            &mut s,
                            CombatStage::Isolate,
                            now,
                            &format!("{why} — COMBAT since locked on non-heuristic evidence"),
                        )
                    } else {
                        None
                    }
                };
                if let Some(job) = job {
                    self.dispatch(job);
                }
            }
        }
        // Lab PR 217 (capability C17): an ISOLATE that left a family not
        // isolated is retried, a bounded number of times, once its wait
        // has passed.
        let retry = {
            let mut s = self.inner.state.lock();
            match &s.isolation {
                Isolation::Failed {
                    attempts,
                    retry_at: Some(at),
                    why,
                } if s.engaged && now >= *at => {
                    let reason = format!(
                        "retry ISOLATE (attempt {} of {}): the last attempt left {why}",
                        attempts + 1,
                        self.inner.cfg.isolate_attempts
                    );
                    self.queue_drive(&mut s, CombatStage::Isolate, now, &reason)
                }
                _ => None,
            }
        };
        if let Some(job) = retry {
            self.dispatch(job);
        }
    }

    /// Stand down — admin released COMBAT, or (external audit POS-001) an
    /// unlocked COMBAT decayed. Clears the episode, lifts the
    /// surgical soft-egress blocks. (The full-isolation iptables teardown
    /// is performed by the posture release hook via
    /// `NetworkIsolator::release`, which holds the Ed25519 `UnlockToken`.)
    pub fn stand_down(&self, now: Instant) {
        self.stand_down_inner(now, None);
    }

    /// [`Self::stand_down`], returning once every step queued before it
    /// — an ISOLATE among them — has run, or after `wait`. External audit
    /// CMB-012: the release hook lifts the iptables isolation only after
    /// this, so a step taken just before an admin unlock cannot isolate
    /// the host after the release.
    pub fn stand_down_and_wait(&self, now: Instant, wait: Duration) {
        self.stand_down_inner(now, Some(wait));
    }

    fn stand_down_inner(&self, now: Instant, wait: Option<Duration>) {
        let job = {
            let mut s = self.inner.state.lock();
            if !s.engaged {
                return;
            }
            let from = s.stage;
            // External audit CMB-010 (stop-gap): only what this episode
            // blocked is released — not every attributed PID.
            let blocked: Vec<Arc<H::Proc>> = s.blocked.values().cloned().collect();
            let episode = s.episode + 1;
            *s = LadderState::idle(now, episode);
            info!(
                target: "combat.ladder",
                from = %from,
                "COMBAT: stand-down (admin release, or an unlocked COMBAT decayed) — \
                 active response cleared"
            );
            (from, blocked)
        };
        let (from, blocked) = job;
        let (done_tx, done_rx) = match wait {
            Some(_) => {
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                (Some(tx), Some(rx))
            }
            None => (None, None),
        };
        self.dispatch(Job::StandDown {
            from,
            blocked,
            done: done_tx,
        });
        if let (Some(rx), Some(wait)) = (done_rx, wait) {
            if rx.recv_timeout(wait).is_err() {
                warn!(
                    target: "combat.ladder",
                    wait_secs = wait.as_secs(),
                    "COMBAT: stand-down still queued behind a running step — releasing anyway"
                );
            }
        }
    }
}

impl<H: CombatHost> Inner<H> {
    /// External audit CMB-027: evidence before enforcement, checked. A
    /// transition the audit log did not take is logged here whole, at
    /// ERROR — then the journal line is its record until the sink writes it
    /// late — and the ladder proceeds: holding the next stage on the audit
    /// log would let whoever breaks it (fills its filesystem) prevent the
    /// containment.
    fn record(&self, t: StageTransition) {
        if let Err(why) = self.evidence.record_stage(&t) {
            // Lab PR 245: the cause and the offenders' identities too — this
            // line may be the transition's only record.
            let details: Vec<serde_json::Value> = t.details.iter().map(|d| d.to_json()).collect();
            tracing::error!(
                target: "combat.audit",
                from = t.from.map(|s| s.as_str()).unwrap_or("-"),
                to = %t.to,
                trigger = ?t.trigger(),
                cause = %nn_model::log_escape::Escaped(
                    &t.cause.as_ref().map(|c| c.to_json().to_string()).unwrap_or_default()
                ),
                offenders = ?t.offenders,
                offender_details = %nn_model::log_escape::Escaped(
                    &serde_json::Value::from(details).to_string()
                ),
                added = %nn_model::log_escape::Escaped(
                    &t.added
                        .as_ref()
                        .map(|a| format!("pid {} by {}", a.offender.pid, a.by.summary()))
                        .unwrap_or_default()
                ),
                reason = %nn_model::log_escape::Escaped(&t.reason),
                why = %why,
                "COMBAT stage transition NOT in the signed audit log — enforcement proceeds"
            );
        }
    }

    /// Lab PR 217 (capability C17): an action's outcome, signed after it
    /// ran. Like [`Self::record`], an entry the audit log refuses is logged
    /// whole at ERROR and the ladder proceeds.
    fn record_outcome(&self, o: ActionOutcome) {
        if let Err(why) = self.evidence.record_outcome(&o) {
            tracing::error!(
                target: "combat.audit",
                stage = %o.stage,
                action = o.action,
                result = %nn_model::log_escape::Escaped(&o.result_text()),
                why = %why,
                "COMBAT action outcome NOT in the signed audit log — the ladder proceeds"
            );
        }
    }

    /// Lab PR 217 (capability C17): what ISOLATE attempt `attempt` of
    /// `episode` did, into the state and the signed log. The stage reads
    /// ISOLATE once the host is isolated (IPv4 read back); a family left
    /// not isolated is retried by the tick while attempts remain.
    fn settle_isolation(
        &self,
        episode: u64,
        attempt: u32,
        now: Instant,
        trigger: Option<TriggerType>,
        outcome: IsolateOutcome,
    ) {
        let max = self.cfg.isolate_attempts.max(1);
        let (next, result, summary, detail) = match &outcome {
            IsolateOutcome::NotApplied(why) => (
                Isolation::NotApplied,
                OutcomeResult::Failure,
                format!("not applied: {why}"),
                serde_json::json!({ "applied": false, "why": why }),
            ),
            // Lot 370 (F10-1): the gate decided it and applied nothing.
            IsolateOutcome::WouldHave(why) => (
                Isolation::NotApplied,
                OutcomeResult::WouldHave,
                format!("would have isolated the host; not applied: {why}"),
                serde_json::json!({ "applied": false, "would_have": true, "why": why }),
            ),
            IsolateOutcome::Applied(report) => {
                let summary = report.summary("isolated (read back)");
                let next = if report.complete() {
                    Isolation::Done
                } else {
                    Isolation::Failed {
                        attempts: attempt,
                        retry_at: (attempt < max)
                            .then(|| now + self.cfg.isolate_retry_after * attempt),
                        why: summary.clone(),
                    }
                };
                let retry_in = match &next {
                    Isolation::Failed {
                        retry_at: Some(_), ..
                    } => Some((self.cfg.isolate_retry_after * attempt).as_secs()),
                    _ => None,
                };
                let detail = serde_json::json!({
                    "applied": true,
                    "v4": report.v4.describe_short(),
                    "v6": report.v6.describe_short(),
                    "engaged": report.engaged(),
                    "complete": report.complete(),
                    "retry_in_secs": retry_in,
                });
                // `success` only when both families are isolated: an
                // unavailable one (no ip6tables, no v6 ruleset) is not
                // retried, but it is a hole, and the row says so.
                let both = report.v4 == FamilyOutcome::Done && report.v6 == FamilyOutcome::Done;
                let result = if both {
                    OutcomeResult::Success
                } else {
                    OutcomeResult::Failure
                };
                (next, result, summary, detail)
            }
        };
        let engaged = matches!(&outcome, IsolateOutcome::Applied(r) if r.engaged());
        let exhausted = matches!(next, Isolation::Failed { retry_at: None, .. });
        let next_kind = next.clone();
        {
            let mut s = self.state.lock();
            if s.engaged && s.episode == episode {
                if engaged {
                    s.stage = CombatStage::Isolate;
                    s.stage_since = now;
                }
                s.isolation = next;
            }
        }
        let mut detail = detail;
        detail["attempt"] = serde_json::Value::from(attempt);
        detail["max_attempts"] = serde_json::Value::from(max);
        let summary = format!("attempt {attempt} of {max}: {summary}");
        if result == OutcomeResult::Success {
            info!(target: "combat.ladder", outcome = %summary, "COMBAT: ISOLATE verified");
        } else if result == OutcomeResult::WouldHave {
            warn!(
                target: "combat.ladder",
                outcome = %summary,
                "COMBAT: detect-only — would have ISOLATED the host; nothing applied, the host \
                 stays on the network"
            );
        } else if matches!(next_kind, Isolation::Done) {
            warn!(
                target: "combat.ladder",
                outcome = %summary,
                "COMBAT: ISOLATE in place with a family that cannot be isolated on this host"
            );
        } else if exhausted {
            tracing::error!(
                target: "combat.ladder",
                outcome = %summary,
                "COMBAT: ISOLATE did not take after every attempt — no further retry this episode"
            );
        } else {
            warn!(target: "combat.ladder", outcome = %summary, "COMBAT: ISOLATE incomplete");
        }
        self.record_outcome(ActionOutcome {
            stage: CombatStage::Isolate,
            action: "isolate",
            trigger,
            result,
            summary,
            detail,
        });
    }

    /// Run one job (on the worker, or inline).
    fn run(&self, job: Job<H>) {
        let current = |episode: u64| {
            let s = self.state.lock();
            s.engaged && s.episode == episode
        };
        match job {
            Job::Investigate {
                episode,
                offenders,
                cause,
            } => {
                if !current(episode) {
                    return self.dropped("INVESTIGATE");
                }
                self.actuator.begin_episode();
                // Surgical soft egress: block ONLY the offender(s) so a
                // real threat can't exfiltrate while we analyse, without
                // the full host lockout. A host-critical offender is
                // SKIPPED (cutting sshd / the agent / the watchdog / init
                // mid-INVESTIGATE would lock the operator out or blind the
                // defender); its escalation is deferred to NEUTRALIZE.
                //
                // KNOWN GAP: a spared offender has NO egress cut during
                // the investigate window; its pre-deadline containment is
                // the `observe` jump-ahead (a fresh `TcpConnect`), not DNS
                // or an established socket.
                let mut notes = Vec::new();
                let mut shortened = false;
                for target in &offenders {
                    let (note, first_failure) = self.soft_block(episode, target, false);
                    shortened |= first_failure;
                    notes.extend(note);
                }
                let mut reason = "COMBAT entry — investigate first, network up".to_string();
                if !notes.is_empty() {
                    reason.push_str(&format!(" | soft egress: {}", notes.join("; ")));
                }
                // External audit CMB-014: said where the failed block is
                // (lab PR 245: the offender is in this row from the start,
                // so the block's record of its own is no longer separate).
                if shortened {
                    reason.push_str(&format!(
                        " — an offender is not contained; INVESTIGATE shortened to {} s",
                        self.cfg
                            .investigate_window
                            .min(self.cfg.failed_block_window)
                            .as_secs()
                    ));
                }
                // Lab PR 245: the episode's cause and the offender it opened
                // against, as captured when it opened.
                self.record(StageTransition {
                    from: None,
                    to: CombatStage::Investigate,
                    cause: Some(cause),
                    offenders: offenders.iter().map(|a| a.proc.pid()).collect(),
                    details: offenders.iter().map(|a| Arc::clone(&a.id)).collect(),
                    added: None,
                    reason,
                });
            }
            Job::SoftBlock { episode, target } => {
                if !current(episode) {
                    return self.dropped("soft egress");
                }
                self.soft_block(episode, &target, true);
            }
            Job::Added {
                episode,
                target,
                by,
            } => {
                if !current(episode) {
                    return self.dropped("offender added");
                }
                // As INVESTIGATE: the block first, its outcome in the row.
                let (note, first_failure) = self.soft_block(episode, &target, false);
                let pid = target.proc.pid();
                let (stage, named) = {
                    let s = self.state.lock();
                    (s.stage, s.named())
                };
                let mut reason = format!(
                    "offender {pid} added by a later COMBAT entry ({}); the episode's cause is \
                     unchanged",
                    by.summary()
                );
                if let Some(note) = note {
                    reason.push_str(&format!(" | soft egress: {note}"));
                    if first_failure {
                        reason.push_str(&format!(
                            " — the offender is not contained; INVESTIGATE shortened to {} s",
                            self.cfg
                                .investigate_window
                                .min(self.cfg.failed_block_window)
                                .as_secs()
                        ));
                    }
                }
                let mut t = named.transition(Some(stage), stage, reason);
                t.added = Some(Addition {
                    offender: Arc::clone(&target.id),
                    by,
                });
                self.record(t);
            }
            Job::Drive {
                episode,
                target,
                now,
                reason,
            } => {
                {
                    let mut s = self.state.lock();
                    if s.episode == episode {
                        s.drive_queued = false;
                    }
                }
                if !current(episode) {
                    return self.dropped(target.as_str());
                }
                self.drive_to(target, now, &reason);
                self.close_exited();
            }
            Job::StandDown {
                from,
                blocked,
                done,
            } => {
                info!(
                    target: "combat.ladder",
                    from = %from,
                    blocked = blocked.len(),
                    "COMBAT: stand-down — releasing the soft egress blocks of the closed episode"
                );
                for target in blocked {
                    self.actuator.soft_egress_clear(&target);
                }
                // External audit CMB-027: the episode's transitions the
                // audit log refused do not wait for the next episode.
                self.evidence.retry_pending();
                if let Some(done) = done {
                    let _ = done.try_send(());
                }
            }
        }
    }

    /// Close the pidfds of attributed processes that have exited — a
    /// NEUTRALIZE kills them, and a large episode would otherwise keep a
    /// descriptor per dead process until the stand-down.
    fn close_exited(&self) {
        let mut s = self.state.lock();
        let s = &mut *s;
        let refs = s
            .offenders
            .values_mut()
            .map(|a| &mut a.proc)
            .chain(s.blocked.values_mut());
        for r in refs {
            if r.has_fd() && !r.is_live() {
                *r = Arc::new(r.without_fd());
            }
        }
    }

    fn dropped(&self, what: &str) {
        info!(
            target: "combat.ladder",
            step = what,
            "COMBAT: a step of a closed episode was dropped"
        );
    }

    /// Soft-block one offender of `episode`; record the outcome in the
    /// state. Returns a note for the evidence when the block did not take
    /// effect or the process was spared, and whether this was the
    /// episode's first failed block. With `record`, the episode's first
    /// failed block is a signed record of its own (an offender attributed
    /// by lateral spread after the INVESTIGATE record was written).
    fn soft_block(
        &self,
        episode: u64,
        attributed: &Attributed<H>,
        record: bool,
    ) -> (Option<String>, bool) {
        let target = &attributed.proc;
        let pid = target.pid();
        if self.is_gone(target) {
            return (
                Some(format!("{pid} not blocked (process already exited)")),
                false,
            );
        }
        if let Some(reason) = self.protected.protected_reason(pid) {
            warn!(
                target: "combat.ladder",
                pid,
                protected = %reason,
                "COMBAT: refusing surgical soft-egress on host-critical process — \
                 skipped (network left intact)"
            );
            return (Some(format!("{pid} spared ({reason})")), false);
        }
        let outcome = self.actuator.soft_egress_block(target);
        let mut s = self.state.lock();
        let ours = s.engaged && s.episode == episode;
        // Lot 312 (review F2): a partial block is a block for the
        // stand-down (the process was moved) and a failure for the window.
        let outcome = match outcome {
            SoftBlock::Partial(why) => {
                if ours {
                    s.blocked.insert(pid, Arc::clone(target));
                } else {
                    drop(s);
                    self.actuator.soft_egress_clear(target);
                    s = self.state.lock();
                }
                SoftBlock::Failed(format!("PARTIAL: {why}"))
            }
            other => other,
        };
        match outcome {
            SoftBlock::Blocked => {
                if ours {
                    s.blocked.insert(pid, Arc::clone(target));
                } else {
                    // The episode closed while the block ran: its
                    // stand-down did not know this process — release it
                    // here, or it would stay blocked with no release.
                    drop(s);
                    info!(
                        target: "combat.ladder",
                        pid,
                        "COMBAT: a soft block finished after its episode closed — released"
                    );
                    self.actuator.soft_egress_clear(target);
                }
                (None, false)
            }
            SoftBlock::NotNeeded(why) => (Some(format!("{pid} not blocked ({why})")), false),
            SoftBlock::Partial(_) => unreachable!("mapped to Failed above"),
            SoftBlock::Failed(why) => {
                // External audit CMB-014: the offender is not contained
                // while we analyse — the episode's INVESTIGATE is shorter.
                let first = ours && !s.block_failed;
                if ours {
                    s.block_failed = true;
                }
                let (stage, cause) = (s.stage, s.cause.clone());
                drop(s);
                let window = self
                    .cfg
                    .investigate_window
                    .min(self.cfg.failed_block_window);
                warn!(
                    target: "combat.ladder",
                    pid,
                    why = %why,
                    window_secs = window.as_secs(),
                    "COMBAT: soft egress block did NOT take effect — the INVESTIGATE window is shortened"
                );
                if record && first {
                    self.record(StageTransition {
                        from: Some(stage),
                        to: stage,
                        cause,
                        offenders: vec![pid],
                        details: vec![Arc::clone(&attributed.id)],
                        added: None,
                        reason: format!(
                            "soft egress: {pid} FAILED ({why}) — the offender is not contained; \
                             INVESTIGATE shortened to {} s",
                            window.as_secs()
                        ),
                    });
                }
                (Some(format!("{pid} FAILED ({why})")), first)
            }
        }
    }

    /// Partition the offenders into `(actionable, spared)` — the
    /// host-critical processes (PID 1, the agent, its watchdog, sshd) are
    /// pulled out with their [`ProtectedReason`] and never handed to the
    /// actuator.
    /// External audit CMB-004: an offender that has exited is gone — the
    /// guard's lookup by PID would judge the process that holds the PID
    /// now (an sshd child, a restarted watchdog: spared, then ISOLATE).
    fn is_gone(&self, r: &H::Proc) -> bool {
        !self.actuator.same_process(r, 0) && r.capture_errno().is_none()
    }

    #[allow(clippy::type_complexity)]
    fn split_protected(
        &self,
        refs: &[Arc<H::Proc>],
    ) -> (Vec<Arc<H::Proc>>, Vec<(u32, ProtectedReason)>) {
        let mut actionable = Vec::new();
        let mut spared = Vec::new();
        for r in refs {
            if self.is_gone(r) {
                // the kill reports it gone
                actionable.push(Arc::clone(r));
                continue;
            }
            match self.protected.protected_reason(r.pid()) {
                Some(reason) => spared.push((r.pid(), reason)),
                None => actionable.push(Arc::clone(r)),
            }
        }
        (actionable, spared)
    }

    /// Advance to `target`, performing each stage's evidence + actuator
    /// side effects WITHOUT holding the state lock across them. Each
    /// `(mutate-state, drop-lock, side-effect)` is a distinct critical
    /// section, so a blocking kill / iptables / audit shell-out never
    /// serialises against `current_stage()` or the drivers.
    ///
    /// NEUTRALIZE chains into ISOLATE when the threat is uncontainable.
    /// The `neutralize_attempted` flag and the [`Isolation`] progress
    /// persist in the state across the re-lock gap, so a repeated advance
    /// can never double-neutralize or run two isolations at once (its
    /// under-lock check yields [`LadderStep::None`]); an isolation that did
    /// not take is retried by the tick, bounded (lab PR 217). Evidence for
    /// a stage is ALWAYS emitted before that stage's enforcement action —
    /// so the dossier precedes any isolation in every COMBAT case — and the
    /// action's outcome after it.
    fn drive_to(&self, target: CombatStage, now: Instant, reason: &str) {
        let mut target = target;
        let mut reason = reason.to_string();
        loop {
            // External audit POS-001: asked before taking the state lock,
            // so the posture's lock is never taken under the ladder's.
            let isolation_allowed = target != CombatStage::Isolate || (self.isolation_gate)();
            // ── Critical section: decide + mutate state, extract work ──
            let step: LadderStep<H> = {
                let mut s = self.state.lock();
                if !s.engaged {
                    LadderStep::None
                } else {
                    match target {
                        CombatStage::Neutralize => {
                            if s.neutralize_attempted || s.stage >= CombatStage::Neutralize {
                                LadderStep::None
                            } else {
                                let from = s.stage;
                                s.neutralize_attempted = true;
                                s.stage = CombatStage::Neutralize;
                                s.stage_since = now;
                                LadderStep::Neutralize {
                                    from,
                                    named: s.named(),
                                    refs: s
                                        .offenders
                                        .values()
                                        .map(|a| Arc::clone(&a.proc))
                                        .collect(),
                                }
                            }
                        }
                        CombatStage::Isolate => {
                            // Lab PR 217: settled (isolated, not
                            // applicable, attempts used up) or under way.
                            let settled = matches!(
                                s.isolation,
                                Isolation::Done
                                    | Isolation::NotApplied
                                    | Isolation::Running(_)
                                    | Isolation::Failed { retry_at: None, .. }
                            );
                            if settled {
                                LadderStep::None
                            } else if !isolation_allowed {
                                if s.isolation_deferred.replace(reason.clone()).is_some() {
                                    LadderStep::None
                                } else {
                                    LadderStep::IsolationRefused {
                                        from: s.stage,
                                        named: s.named(),
                                    }
                                }
                            } else {
                                // Lab PR 217: the attempt is recorded as
                                // running — the stage moves to ISOLATE only
                                // once it isolated the host (below).
                                let attempt = match s.isolation {
                                    Isolation::Failed { attempts, .. } => attempts + 1,
                                    _ => 1,
                                };
                                s.isolation_deferred = None;
                                s.isolation = Isolation::Running(attempt);
                                LadderStep::Isolate {
                                    from: s.stage,
                                    named: s.named(),
                                    attempt,
                                    episode: s.episode,
                                }
                            }
                        }
                        CombatStage::Investigate => LadderStep::None,
                    }
                }
            }; // ── state lock RELEASED here, before any side effect ──

            match step {
                LadderStep::None => return,
                LadderStep::Neutralize { from, named, refs } => {
                    let trigger = named.trigger();
                    // Lot 282 (Tappa Prove P0): never a kill on ONE
                    // heuristic arm. The posture reaches COMBAT on a
                    // heuristic only with a signal of another kind of
                    // evidence in the actor's scope; a cause without one
                    // (the sustained knob, a future path) holds the
                    // NEUTRALIZE: nothing killed or quarantined, and no
                    // ISOLATE for it — the offenders were spared by choice,
                    // not found uncontainable. Signed, as every stage.
                    if let Some(cause) = named.cause.as_deref().filter(|c| c.single_heuristic_arm())
                    {
                        let why = format!(
                            "NEUTRALIZE held ({reason}): COMBAT rests on one heuristic arm — {} — \
                             with no signal of another kind of evidence vouching for it; the \
                             offenders are not killed, quarantined or isolated",
                            cause.summary()
                        );
                        warn!(
                            target: "combat.ladder",
                            offenders = ?named.offenders,
                            cause = %cause.summary(),
                            "COMBAT: NEUTRALIZE held — single heuristic arm, no kill"
                        );
                        self.record(named.transition(Some(from), CombatStage::Neutralize, why));
                        return;
                    }
                    // Pull host-critical processes out of the kill set: the
                    // ladder never SIGKILLs init / the agent / its watchdog
                    // / sshd. A spared offender is logged here and, because
                    // we refused to kill it, is by definition uncontainable
                    // at the process level — so it drives the escalation to
                    // ISOLATE below.
                    let (actionable, spared) = self.split_protected(&refs);
                    let actionable_pids: Vec<u32> = actionable.iter().map(|r| r.pid()).collect();
                    // Lot M19 (the one comma rule): a spared system daemon
                    // (journald, udevd, a package manager) is no reason to
                    // ISOLATE — the kernel refused what it did, the agent
                    // signed it, and that is the whole response to it.
                    // Not in a COMBAT an operator forced (the lab VM gate of
                    // #678): there every spared process escalates, as before
                    // the lot — the operator's order keeps the full ladder.
                    let forced = named
                        .cause
                        .as_deref()
                        .is_some_and(CombatCause::operator_forced);
                    let escalates = |why: &ProtectedReason| forced || why.escalates();
                    let escalating = spared.iter().any(|(_, why)| escalates(why));
                    for (pid, why) in &spared {
                        if escalates(why) {
                            warn!(
                                target: "combat.ladder",
                                pid,
                                protected = %why,
                                "COMBAT: NEUTRALIZE refusing to kill host-critical offender — \
                                 spared; threat to be contained at the network level (ISOLATE)"
                            );
                        } else {
                            warn!(
                                target: "combat.ladder",
                                pid,
                                protected = %why,
                                "COMBAT: NEUTRALIZE refusing to kill a system daemon the host \
                                 depends on — spared; the kernel's deny and its signed record \
                                 are the response, no escalation for it"
                            );
                        }
                    }
                    // Lot 370 (F10-1): under the gate the decision is
                    // logged as one — nothing will be killed.
                    if self.actuator.is_dry_run() {
                        warn!(
                            target: "combat.ladder",
                            offenders = ?actionable_pids,
                            spared = ?spared.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
                            reason = %reason,
                            "COMBAT: NEUTRALIZE decided — detect-only: would kill + quarantine the \
                             offending process(es); nothing will be killed or quarantined"
                        );
                    } else {
                        warn!(
                            target: "combat.ladder",
                            offenders = ?actionable_pids,
                            spared = ?spared.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
                            reason = %reason,
                            "COMBAT: NEUTRALIZE — kill + quarantine offending process(es), no isolation"
                        );
                    }
                    // Evidence FIRST — captured/emitted before the
                    // neutralization (and before any later isolation). The
                    // record carries the FULL attributed set plus a note of
                    // who was spared, so the audit trail is complete.
                    let neutralize_reason = if spared.is_empty() {
                        reason.clone()
                    } else {
                        format!(
                            "{reason} | host-critical offenders spared (not killed): {}",
                            fmt_protected(&spared)
                        )
                    };
                    self.record(named.clone().transition(
                        Some(from),
                        CombatStage::Neutralize,
                        neutralize_reason,
                    ));

                    // Every offender host-critical → nothing to kill. Go
                    // straight to ISOLATE without troubling the actuator
                    // (calling neutralize(&[]) would mislabel the cause as
                    // "no offender attributed").
                    if actionable.is_empty() && !spared.is_empty() && !escalating {
                        warn!(
                            target: "combat.ladder",
                            spared = %fmt_protected(&spared),
                            "COMBAT: every attributed offender is a system daemon the agent never \
                             kills or contains — nothing killed, no ISOLATE; the denies stand, and \
                             the episode goes back to INVESTIGATE for any other offender"
                        );
                        self.record_outcome(neutralize_outcome(
                            trigger,
                            &NeutralizeReport::default(),
                            &spared,
                        ));
                        // the review of #678 (P1-1): not the episode's
                        // NEUTRALIZE — the next offender gets the ladder
                        let back = {
                            let mut s = self.state.lock();
                            let back = s.engaged
                                && s.neutralize_attempted
                                && s.stage == CombatStage::Neutralize;
                            if back {
                                s.neutralize_attempted = false;
                                s.stage = from;
                                s.stage_since = now;
                                s.daemons_spared.extend(spared.iter().map(|(pid, _)| *pid));
                            }
                            back
                        };
                        // the re-check of #678 (NEW-1): the way back signed,
                        // as every stage — the chain showed NEUTRALIZE
                        if back {
                            self.record(named.transition(
                                Some(CombatStage::Neutralize),
                                from,
                                format!(
                                    "every offender a spared system daemon ({}): nothing \
                                     killed, not the episode's NEUTRALIZE — back to {from} for \
                                     any other offender",
                                    fmt_protected(&spared)
                                ),
                            ));
                        }
                        return;
                    }
                    if actionable.is_empty() && !spared.is_empty() {
                        warn!(
                            target: "combat.ladder",
                            "COMBAT: all attributed offenders are host-critical and were spared — \
                             escalating to ISOLATE (last resort)"
                        );
                        self.record_outcome(neutralize_outcome(
                            trigger,
                            &NeutralizeReport::default(),
                            &spared,
                        ));
                        reason = format!(
                            "all attributed offenders host-critical, spared: {}",
                            fmt_protected(&spared)
                        );
                        target = CombatStage::Isolate;
                        continue;
                    }

                    // Lab PR 217 (capability C17): every offender handled,
                    // each one's outcome signed after the kill.
                    let report = self.actuator.neutralize(&actionable);
                    self.record_outcome(neutralize_outcome(trigger, &report, &spared));
                    let outcome = report.outcome();
                    // Lab PR 222: the copy-on-first-write guard hears the
                    // offenders a NEUTRALIZE contained (lot 370, F10-1: not
                    // a would-have — nothing was killed).
                    if matches!(outcome, NeutralizeOutcome::Contained) {
                        if let Some(hook) = &self.neutralize_hook {
                            hook(&actionable);
                        }
                    }
                    match outcome {
                        NeutralizeOutcome::Contained if !escalating => {
                            info!(
                                target: "combat.ladder",
                                offenders = ?actionable_pids,
                                "COMBAT: threat NEUTRALIZED and verified contained — \
                                 host stays on the network (no isolation)"
                            );
                            return;
                        }
                        // Lot 370 (F10-1): decided as a containment would
                        // be (no ISOLATE for it), said as what it is.
                        NeutralizeOutcome::WouldHaveContained if !escalating => {
                            warn!(
                                target: "combat.ladder",
                                offenders = ?actionable_pids,
                                "COMBAT: detect-only — would have NEUTRALIZED the threat; nothing \
                                 was killed or quarantined, the offending process(es) still run"
                            );
                            return;
                        }
                        NeutralizeOutcome::Contained => {
                            // Killable offenders contained, but a spared
                            // host-critical offender remains implicated and
                            // could not be neutralized → escalate.
                            warn!(
                                target: "combat.ladder",
                                spared = ?spared.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
                                "COMBAT: actionable offenders contained but host-critical offender(s) \
                                 spared — escalating to ISOLATE (cannot contain them at process level)"
                            );
                            reason = format!(
                                "host-critical offender(s) spared, cannot contain at process level: {}",
                                fmt_protected(&spared)
                            );
                            target = CombatStage::Isolate;
                            // loop → ISOLATE (fresh critical section)
                        }
                        NeutralizeOutcome::WouldHaveContained => {
                            // Lot 370 (F10-1): the same escalation, said as
                            // a would-have (ISOLATE signs its own).
                            warn!(
                                target: "combat.ladder",
                                spared = ?spared.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
                                "COMBAT: detect-only — the actionable offenders would have been \
                                 contained (nothing was killed), host-critical offender(s) spared — \
                                 escalating to ISOLATE"
                            );
                            reason = format!(
                                "host-critical offender(s) spared, cannot contain at process level: {}",
                                fmt_protected(&spared)
                            );
                            target = CombatStage::Isolate;
                            // loop → ISOLATE (fresh critical section)
                        }
                        NeutralizeOutcome::Uncontainable { reason: why } => {
                            warn!(
                                target: "combat.ladder",
                                offenders = ?actionable_pids,
                                why,
                                "COMBAT: neutralization INSUFFICIENT — escalating to ISOLATE (last resort)"
                            );
                            reason = format!("neutralization failed: {why}");
                            target = CombatStage::Isolate;
                            // loop → ISOLATE (fresh critical section)
                        }
                    }
                }
                LadderStep::IsolationRefused { from, named } => {
                    warn!(
                        target: "combat.ladder",
                        offenders = ?named.offenders,
                        reason = %reason,
                        "COMBAT: ISOLATE refused — COMBAT rests on heuristic evidence only \
                         (unlocked); containment stays at the process level until the \
                         posture locks COMBAT"
                    );
                    self.record(named.transition(
                        Some(from),
                        from,
                        format!(
                            "ISOLATE refused ({reason}): COMBAT rests on heuristic evidence only, \
                             which any local user can produce; the host stays on the network"
                        ),
                    ));
                    return;
                }
                LadderStep::Isolate {
                    from,
                    named,
                    attempt,
                    episode,
                } => {
                    let trigger = named.trigger();
                    warn!(
                        target: "combat.ladder",
                        offenders = ?named.offenders,
                        reason = %reason,
                        attempt,
                        "COMBAT: ISOLATE (last resort) — engaging full network isolation"
                    );
                    // Evidence FIRST — emitted before the iptables DROP,
                    // so isolation never blinds the operator. A retry's
                    // decision is the first attempt's; its outcome is
                    // recorded below like every attempt's.
                    if attempt == 1 {
                        self.record(named.transition(
                            Some(from),
                            CombatStage::Isolate,
                            reason.clone(),
                        ));
                    }
                    let outcome = self.actuator.isolate();
                    self.settle_isolation(episode, attempt, now, trigger, outcome);
                    return;
                }
            }
        }
    }
}
/// Render the spared host-critical offenders for an audit reason string,
/// e.g. `ssh-service(sshd) (pid 4242), northnarrow-watchdog (pid 4300)`.
fn fmt_protected(spared: &[(u32, ProtectedReason)]) -> String {
    spared
        .iter()
        .map(|(pid, reason)| format!("{reason} (pid {pid})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Lab PR 217 (capability C17): the signed outcome of a NEUTRALIZE — one
/// entry per offender handed to the actuator, and the host-critical ones
/// spared (never killed). `success` only when every offender is contained
/// and none was spared.
///
/// Lot 370 (F10-1): an offender the gate held (would have been killed) is
/// not contained: a NEUTRALIZE that killed nothing read `success`, "N
/// contained". One with every offender held, none uncontained and none
/// spared is a would-have — "would have contained N" —; any other with a
/// held kill is not a success either.
fn neutralize_outcome(
    trigger: Option<TriggerType>,
    report: &NeutralizeReport,
    spared: &[(u32, ProtectedReason)],
) -> ActionOutcome {
    let contained = report.offenders.iter().filter(|o| o.contained()).count();
    let would = report.offenders.iter().filter(|o| o.would_have()).count();
    let not = report.offenders.len() - contained - would;
    let mut summary = if would > 0 && contained == 0 && not == 0 {
        format!(
            "detect-only: would have contained {would} offender(s) (killed and quarantined); \
             none contained — nothing was killed or quarantined"
        )
    } else if would > 0 {
        format!(
            "{} offender(s) handled: {contained} contained, {would} would have been (detect-only: \
             not killed), {not} NOT contained",
            report.offenders.len()
        )
    } else {
        format!(
            "{} offender(s) handled: {contained} contained, {not} NOT contained",
            report.offenders.len()
        )
    };
    if let NeutralizeOutcome::Uncontainable { reason } = report.outcome() {
        // Lot 312 (external bug hunt 1.4, BUG-120): an empty report with
        // offenders spared is the all-host-critical NEUTRALIZE (nothing
        // handed to the actuator), not "no offending process attributed".
        if not > 0 || (report.offenders.is_empty() && spared.is_empty()) {
            summary.push_str(&format!(" ({reason})"));
        }
    }
    if !spared.is_empty() {
        summary.push_str(&format!(
            "; host-critical, spared (not killed): {}",
            fmt_protected(spared)
        ));
    }
    let offenders: Vec<serde_json::Value> = report
        .offenders
        .iter()
        .map(|o| {
            let mut row = serde_json::json!({
                "pid": o.pid,
                "contained": o.contained(),
                "kill": o.kill,
                "quarantine": o.quarantine,
            });
            if o.would_have() {
                row["would_have"] = serde_json::Value::Bool(true);
            }
            row
        })
        .collect();
    let spared_rows: Vec<serde_json::Value> = spared
        .iter()
        .map(|(pid, why)| serde_json::json!({ "pid": pid, "reason": why.to_string() }))
        .collect();
    ActionOutcome {
        stage: CombatStage::Neutralize,
        action: "kill+quarantine",
        trigger,
        result: if report.offenders.is_empty() || not > 0 || !spared.is_empty() {
            OutcomeResult::Failure
        } else if would > 0 {
            OutcomeResult::WouldHave
        } else {
            OutcomeResult::Success
        },
        summary,
        detail: serde_json::json!({ "offenders": offenders, "spared": spared_rows }),
    }
}

/// True if `addr` (interpreted per `family`: 2 = AF_INET, 10 = AF_INET6)
/// is a loopback address. Outbound connects to loopback are not exfil and
/// must not trigger the jump-ahead.
///
/// External audit NET-001: `::ffff:127.0.0.1` (a dual-stack socket) is
/// loopback too.
fn is_loopback(family: u8, addr: &[u8]) -> bool {
    use nn_model::netaddr::{AF_INET, AF_INET6, canonical_ip};
    if family != AF_INET && family != AF_INET6 {
        return false;
    }
    let mut b = [0u8; 16];
    let n = addr.len().min(16);
    b[..n].copy_from_slice(&addr[..n]);
    canonical_ip(family, &b).is_loopback()
}

/// Lot 312 (external bug hunt 1.4, BUG-120): the all-host-critical
/// short-circuit hands `neutralize_outcome` an empty report on purpose
/// (nothing given to the actuator); the signed summary said "no offending
/// process attributed" next to the offender it spared.
#[cfg(test)]
mod bug120 {
    use super::*;

    #[test]
    fn bug120_all_spared_outcome_does_not_say_no_offender_was_attributed() {
        let o = neutralize_outcome(
            Some(TriggerType::ConfirmedIntrusion),
            &NeutralizeReport::default(),
            &[(4242, ProtectedReason::SshService)],
        );
        assert!(!o.success());
        assert!(
            o.summary.contains("ssh-service(sshd) (pid 4242)"),
            "{}",
            o.summary
        );
        assert!(
            !o.summary.contains("no offending process attributed"),
            "the signed NEUTRALIZE outcome says no process was attributed, while pid 4242 \
             was attributed and spared: {}",
            o.summary
        );
    }

    /// Guard: an empty report with nobody spared still says why.
    #[test]
    fn bug120_guard_nothing_attributed_is_still_said() {
        let o = neutralize_outcome(None, &NeutralizeReport::default(), &[]);
        assert!(!o.success());
        assert!(
            o.summary.contains("no offending process attributed"),
            "{}",
            o.summary
        );
    }
}
