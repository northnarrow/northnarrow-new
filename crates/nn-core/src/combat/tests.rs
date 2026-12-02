//! Deterministic stage-logic tests for [`CombatLadder`].
//!
//! The actuator + evidence are mocked into a single ordered call log so a
//! test can assert both *what* happened and *in what order* (notably:
//! the evidence/dossier for a stage is emitted BEFORE that stage's
//! enforcement action — acceptance: a dossier is captured/emitted before
//! any isolation). Time is injected (`Instant`), so the deadline path is
//! exercised without sleeping.
//!
//! R08c (lab PR 252): moved from the agent with the ladder; they run on the
//! portable test host ([`super::host::testing`]: a capture without a
//! descriptor, as the agent's `ProcRef::for_test`). The tests that wire the
//! agent's signing key and audit log, its posture machine, its production
//! actuator or a real process stay in the agent (`combat/host_tests.rs`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use nn_model::Event;
use nn_model::posture_types::TriggerType;

use super::actuator::{
    CombatActuator, Containment, IsolateOutcome, NeutralizeOutcome, NeutralizeReport, SoftBlock,
};
use super::evidence::{ActionOutcome, LadderEvidence, OutcomeResult, StageTransition, Unrecorded};
use super::host::{Capture, CombatHost};
use super::offender::ProcFacts;
use super::{CombatStage, LadderConfig, NoProtectedProcs, ProtectedProcs, ProtectedReason};
use crate::posture::host::testing::TestHost;

/// The ladder on the test host.
type CombatLadder = super::CombatLadder<TestHost>;
/// The test host's capture: a pid and a start, no descriptor.
type ProcRef = <TestHost as CombatHost>::Proc;
use crate::anti_tamper::network_isolate::{FamilyOutcome, IsolationReport};
use crate::posture::{CombatCause, CombatEntry, EntryProcess, TriggerEvidence};

/// Lab PR 245: the evidence the posture cites for `trigger`, raised on an
/// event of `pid`. Lot 282: a heuristic's, as the posture builds it — the
/// posture enters COMBAT on a heuristic only with a signal of another kind
/// of evidence in the actor's scope, so the evidence cites one (a decisive
/// trigger cites none). [`lone_arm`] is a heuristic citing nothing.
fn evidence_of(trigger: TriggerType, pid: Option<u32>) -> TriggerEvidence {
    use nn_model::posture_types::{Confidence, EvidenceClass};
    let confidence =
        trigger.confidence(nn_model::posture_types::RANSOMWARE_COMBAT_WITHOUT_CORROBORATION);
    let corroborated_by = match (confidence, trigger.evidence_class()) {
        (Confidence::Decisive, _) => Vec::new(),
        (_, EvidenceClass::Execution) => {
            vec![(TriggerType::ExfiltrationPattern, EvidenceClass::Network)]
        }
        _ => vec![(TriggerType::ExploitAttempt, EvidenceClass::Execution)],
    };
    TriggerEvidence {
        trigger,
        raised: vec![trigger],
        class: trigger.evidence_class(),
        confidence,
        corroborated_by,
        locked: trigger.locks_combat(),
        scope: "login uid 1000".to_string(),
        event_kind: "ProcessSpawn",
        event_pid: pid,
        event_ns: Some(1),
    }
}

/// What the posture hands the ladder on a COMBAT entry (lab PR 245): the
/// event of `pid` that raised `trigger`. With no trigger, the stand-in
/// cause of the tests that do not read it — `nn-admin debug
/// force-posture` (a real forced COMBAT names no process).
fn entry(pid: Option<u32>, trigger: Option<TriggerType>) -> CombatEntry {
    CombatEntry {
        cause: match trigger {
            Some(t) => CombatCause::Trigger(evidence_of(t, pid)),
            None => CombatCause::DebugForce,
        },
        offender: pid.map(|pid| EntryProcess {
            pid,
            start_ns: 0,
            seen_ns: 0,
        }),
    }
}

/// Lot 282: the entry of a COMBAT that rests on one heuristic arm — the
/// mass-write arm of `ConfirmedIntrusion` (file-system evidence) of `pid`,
/// vouched for by `by` (nothing, or only signals of its own kind).
fn lone_arm(
    pid: u32,
    by: Vec<(TriggerType, nn_model::posture_types::EvidenceClass)>,
) -> CombatEntry {
    let mut e = evidence_of(TriggerType::ConfirmedIntrusion, Some(pid));
    e.class = nn_model::posture_types::EvidenceClass::FileSystem;
    e.event_kind = "MassWrite";
    e.corroborated_by = by;
    CombatEntry {
        cause: CombatCause::Trigger(e),
        offender: Some(EntryProcess {
            pid,
            start_ns: 0,
            seen_ns: 0,
        }),
    }
}

/// Shared ordered call log for the mocks + the test.
#[derive(Clone)]
struct Recorder(Arc<Mutex<Vec<String>>>);

impl Recorder {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }
    fn push(&self, s: impl Into<String>) {
        self.0.lock().push(s.into());
    }
    fn log(&self) -> Vec<String> {
        self.0.lock().clone()
    }
}

struct MockActuator {
    rec: Recorder,
    neutralize_outcome: NeutralizeOutcome,
    /// PIDs whose soft block does not take effect (external audit CMB-014).
    failing_blocks: Vec<u32>,
    /// Lot 312 (review F2): PIDs whose soft block is partial (sockets
    /// opened before it keep sending).
    partial_blocks: Vec<u32>,
    /// Lab PR 217: what each isolate call reports, in order; once used up,
    /// every family isolated.
    isolate_plan: Mutex<std::collections::VecDeque<IsolateOutcome>>,
}

/// Lab PR 217: both families isolated, read back.
fn isolated() -> IsolateOutcome {
    IsolateOutcome::Applied(IsolationReport {
        v4: FamilyOutcome::Done,
        v6: FamilyOutcome::Done,
    })
}

/// A captured process without a pidfd (nothing is signalled), with a
/// start time derived from the PID.
fn mock_ref(pid: u32) -> Arc<ProcRef> {
    Arc::new(ProcRef::for_test(pid, Some(u64::from(pid) * 10)))
}

/// PIDs from here up are offenders that have exited, for the mocks.
const EXITED_FROM: u32 = 90_000;

/// The mocks' identity check: an event start, when there is one, is the
/// captured start ticks as they are (`mock_ref`: the PID × 10); without
/// one, the process is the captured one while it runs (below
/// [`EXITED_FROM`]).
fn mock_same_process(target: &ProcRef, start_ns: u64) -> bool {
    if start_ns == 0 {
        return target.pid() < EXITED_FROM;
    }
    target.start_ticks() == Some(start_ns)
}

fn pids_of(offenders: &[Arc<ProcRef>]) -> Vec<u32> {
    offenders.iter().map(|r| r.pid()).collect()
}

/// Lab PR 245: what the mocks read of a process when it is attributed.
fn mock_facts(pid: u32) -> ProcFacts {
    ProcFacts {
        exe: Some(format!("/tmp/.x/payload-{pid}")),
        cgroup: Some("/user.slice/user-1000.slice/session-3.scope".to_string()),
    }
}

impl CombatActuator<TestHost> for MockActuator {
    fn identify(&self, pid: u32, _start_ns: u64, _seen_ns: u64) -> Arc<ProcRef> {
        mock_ref(pid)
    }
    fn same_process(&self, target: &ProcRef, start_ns: u64) -> bool {
        mock_same_process(target, start_ns)
    }
    fn describe(&self, target: &ProcRef) -> ProcFacts {
        mock_facts(target.pid())
    }
    fn soft_egress_block(&self, target: &ProcRef) -> SoftBlock {
        let pid = target.pid();
        self.rec.push(format!("soft_block:{pid}"));
        if self.failing_blocks.contains(&pid) {
            SoftBlock::Failed("no nft".to_string())
        } else if self.partial_blocks.contains(&pid) {
            SoftBlock::Partial("2 inet socket(s) opened before the move".to_string())
        } else {
            SoftBlock::Blocked
        }
    }
    fn soft_egress_clear(&self, target: &ProcRef) {
        let pid = target.pid();
        assert_eq!(
            target.start_ticks(),
            Some(u64::from(pid) * 10),
            "the process captured at the attribution"
        );
        self.rec.push(format!("soft_clear:{pid}"));
    }
    fn neutralize(&self, offenders: &[Arc<ProcRef>]) -> NeutralizeReport {
        self.rec
            .push(format!("neutralize:{:?}", pids_of(offenders)));
        NeutralizeReport::uniform(&pids_of(offenders), &self.neutralize_outcome)
    }
    fn isolate(&self) -> IsolateOutcome {
        self.rec.push("isolate".to_string());
        self.isolate_plan
            .lock()
            .pop_front()
            .unwrap_or_else(isolated)
    }
    fn is_dry_run(&self) -> bool {
        false
    }
}

struct MockEvidence {
    rec: Recorder,
}

impl LadderEvidence for MockEvidence {
    fn record_stage(&self, t: &StageTransition) -> Result<(), Unrecorded> {
        let from = t.from.map(|s| s.as_str()).unwrap_or("-");
        self.rec.push(format!("audit:{}->{}", from, t.to.as_str()));
        Ok(())
    }
    fn record_outcome(&self, o: &ActionOutcome) -> Result<(), Unrecorded> {
        self.rec.push(format!(
            "outcome:{}:{}",
            o.stage.as_str(),
            match o.result {
                OutcomeResult::Success => "success",
                OutcomeResult::WouldHave => "would_have",
                OutcomeResult::Failure => "failure",
            }
        ));
        Ok(())
    }
}

fn ladder(neutralize: NeutralizeOutcome, window: Duration) -> (CombatLadder, Recorder) {
    let rec = Recorder::new();
    let actuator = Box::new(MockActuator {
        rec: rec.clone(),
        neutralize_outcome: neutralize,
        failing_blocks: Vec::new(),
        partial_blocks: Vec::new(),
        isolate_plan: Default::default(),
    });
    let evidence = Box::new(MockEvidence { rec: rec.clone() });
    let l = CombatLadder::new(
        actuator,
        evidence,
        Box::new(NoProtectedProcs),
        LadderConfig {
            investigate_window: window,
            ..LadderConfig::default()
        },
    );
    (l, rec)
}

/// Stub guard: the given PIDs are host-critical (with the mapped reason);
/// everything else is fair game. Deterministic — no `/proc`.
struct StubProtected(HashMap<u32, ProtectedReason>);

impl ProtectedProcs for StubProtected {
    fn protected_reason(&self, pid: u32) -> Option<ProtectedReason> {
        self.0.get(&pid).copied()
    }
}

/// Evidence sink that captures each transition's `(to, reason)` so a test
/// can assert the escalation reason names the spared process. Kept
/// separate from [`MockEvidence`] so the ordered `Recorder` assertions in
/// the existing tests are untouched.
#[derive(Clone)]
struct ReasonEvidence(Arc<Mutex<Vec<(String, String)>>>);

impl LadderEvidence for ReasonEvidence {
    fn record_stage(&self, t: &StageTransition) -> Result<(), Unrecorded> {
        self.0
            .lock()
            .push((t.to.as_str().to_string(), t.reason.clone()));
        Ok(())
    }
    // The stage transitions only (the order the tests read them in).
    fn record_outcome(&self, _: &ActionOutcome) -> Result<(), Unrecorded> {
        Ok(())
    }
}

/// Ladder with an injected protected-PID set. The shared `Recorder` still
/// captures actuator calls (kill / soft-block / isolate); the returned
/// reasons log captures each stage transition's reason string.
#[allow(clippy::type_complexity)]
fn ladder_protected(
    neutralize: NeutralizeOutcome,
    window: Duration,
    protected: HashMap<u32, ProtectedReason>,
) -> (CombatLadder, Recorder, Arc<Mutex<Vec<(String, String)>>>) {
    let rec = Recorder::new();
    let reasons = Arc::new(Mutex::new(Vec::new()));
    let actuator = Box::new(MockActuator {
        rec: rec.clone(),
        neutralize_outcome: neutralize,
        failing_blocks: Vec::new(),
        partial_blocks: Vec::new(),
        isolate_plan: Default::default(),
    });
    let evidence = Box::new(ReasonEvidence(reasons.clone()));
    let l = CombatLadder::new(
        actuator,
        evidence,
        Box::new(StubProtected(protected)),
        LadderConfig {
            investigate_window: window,
            ..LadderConfig::default()
        },
    );
    (l, rec, reasons)
}

fn tcp_connect(pid: u32, dst: [u8; 4]) -> Event {
    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(&dst);
    Event::TcpConnect {
        pid,
        uid: 1000,
        comm: "x".to_string(),
        family: 2, // AF_INET
        src_addr: [0u8; 16],
        src_port: 1234,
        dst_addr,
        dst_port: 443,
        timestamp_ns: 1,
        fork: Default::default(),
    }
}

fn spawn(pid: u32, ppid: u32) -> Event {
    spawn_started(pid, 0, ppid, 0)
}

/// A spawn whose event carries the starts of the child and its parent.
fn spawn_started(pid: u32, start_ns: u64, ppid: u32, parent_start_ns: u64) -> Event {
    Event::ProcessSpawn {
        pid,
        ppid,
        uid: 1000,
        gid: 1000,
        comm: "x".to_string(),
        filename: "/tmp/x".to_string(),
        timestamp_ns: 1,
        argv: Vec::new(),
        parent_comm: String::new(),
        parent_start_ns,
        start_ns,
        parent_is_kthread: false,
        exe: Default::default(),
        argv_truncated: false,
        filename_truncated: false,
        stdio: Default::default(),
    }
}

// ── Acceptance #2: COMBAT entry → INVESTIGATE, network NOT dropped ──
#[test]
fn engage_enters_investigate_without_isolation() {
    let (l, rec) = ladder(NeutralizeOutcome::Contained, Duration::from_secs(30));
    l.engage(
        &entry(Some(4242), Some(TriggerType::ConfirmedIntrusion)),
        Instant::now(),
    );
    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
    let log = rec.log();
    assert!(
        log.contains(&"soft_block:4242".to_string()),
        "offender gets surgical soft egress, not full isolation: {log:?}"
    );
    assert!(log.iter().any(|e| e == "audit:-->INVESTIGATE"), "{log:?}");
    assert!(
        !log.iter().any(|e| e == "isolate"),
        "COMBAT entry must NOT drop the network: {log:?}"
    );
    assert!(
        !log.iter().any(|e| e.starts_with("neutralize")),
        "no neutralization at INVESTIGATE: {log:?}"
    );
}

// ── Acceptance #3: contained threat → NEUTRALIZE, no isolation ──
#[test]
fn investigate_deadline_advances_to_neutralize_contained_no_isolation() {
    let win = Duration::from_secs(30);
    let (l, rec) = ladder(NeutralizeOutcome::Contained, win);
    let t0 = Instant::now();
    l.engage(
        &entry(Some(900), Some(TriggerType::ExfiltrationPattern)),
        t0,
    );

    // Before the deadline: still investigating.
    l.tick(t0 + Duration::from_secs(5));
    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));

    // After the deadline: neutralize; contained → host stays online.
    l.tick(t0 + win + Duration::from_secs(1));
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    let log = rec.log();
    assert!(log.iter().any(|e| e == "neutralize:[900]"), "{log:?}");
    assert!(
        !log.iter().any(|e| e == "isolate"),
        "a contained threat must NOT isolate: {log:?}"
    );
    assert!(
        log.iter().any(|e| e == "audit:INVESTIGATE->NEUTRALIZE"),
        "{log:?}"
    );
}

// ── Acceptance #4 + #5: uncontainable → ISOLATE, dossier emitted first ──
#[test]
fn uncontainable_threat_escalates_to_isolate_last_resort() {
    let win = Duration::from_secs(30);
    let (l, rec) = ladder(
        NeutralizeOutcome::Uncontainable {
            reason: "respawns via supervisor".to_string(),
        },
        win,
    );
    let t0 = Instant::now();
    l.engage(
        &entry(Some(1234), Some(TriggerType::PersistenceMechanism)),
        t0,
    );
    l.tick(t0 + win + Duration::from_secs(1));

    assert_eq!(l.current_stage(), Some(CombatStage::Isolate));
    let log = rec.log();
    assert!(log.iter().any(|e| e == "isolate"), "must isolate: {log:?}");

    // Acceptance #5: the ISOLATE audit/dossier is emitted BEFORE the
    // isolation action, so the operator is never blinded.
    let audit_idx = log
        .iter()
        .position(|e| e == "audit:NEUTRALIZE->ISOLATE")
        .expect("ISOLATE stage audit must be recorded");
    let isolate_idx = log
        .iter()
        .position(|e| e == "isolate")
        .expect("isolate action must run");
    assert!(
        audit_idx < isolate_idx,
        "evidence must be emitted BEFORE isolation: {log:?}"
    );
}

/// Lot 282 (Tappa Prove P0, lab 04/11: rootless podman killed by
/// NEUTRALIZE after the first pull): the ladder never kills, quarantines or
/// isolates on ONE heuristic arm. A COMBAT whose cause is the mass-write
/// arm with nothing of another kind vouching for it — nothing at all, or
/// repeats of its own file-system kind (the sustained knob) — holds its
/// NEUTRALIZE at the deadline and on a jump-ahead alike, and signs why.
#[test]
fn a_single_heuristic_arm_is_never_killed() {
    use nn_model::posture_types::EvidenceClass;
    let win = Duration::from_secs(30);
    for by in [
        Vec::new(),
        vec![(TriggerType::ConfirmedIntrusion, EvidenceClass::FileSystem)],
        vec![(TriggerType::RansomwareEncryption, EvidenceClass::FileSystem)],
    ] {
        // the deadline
        let (l, rec) = ladder(NeutralizeOutcome::Contained, win);
        let t0 = Instant::now();
        let e = lone_arm(4735, by.clone());
        assert!(e.cause.single_heuristic_arm());
        l.engage(&e, t0);
        l.tick(t0 + win + Duration::from_secs(1));
        l.tick(t0 + win + Duration::from_secs(60));
        assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
        let log = rec.log();
        assert!(
            !log.iter()
                .any(|x| x.starts_with("neutralize") || x == "isolate"),
            "{by:?}: {log:?}"
        );
        assert!(
            log.iter().any(|x| x == "audit:INVESTIGATE->NEUTRALIZE"),
            "{log:?}"
        );
        // the jump-ahead (podman forking its children), with the reason signed
        let (l, rec, reasons) = ladder_protected(
            NeutralizeOutcome::Contained,
            Duration::from_secs(300),
            HashMap::new(),
        );
        l.engage(&lone_arm(4735, by.clone()), t0);
        l.observe(&spawn(4858, 4735), t0 + Duration::from_secs(1));
        assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
        assert!(
            !rec.log()
                .iter()
                .any(|x| x.starts_with("neutralize") || x == "isolate"),
            "{by:?}: {:?}",
            rec.log()
        );
        let reasons = reasons.lock().clone();
        let held = reasons
            .iter()
            .find(|(to, _)| to == "NEUTRALIZE")
            .expect("the held NEUTRALIZE is signed");
        assert!(held.1.contains("NEUTRALIZE held"), "{held:?}");
        assert!(held.1.contains("one heuristic arm"), "{held:?}");
        assert!(
            held.1.contains("ConfirmedIntrusion (FileSystem"),
            "{held:?}"
        );
        assert!(
            !reasons.iter().any(|(to, _)| to == "ISOLATE"),
            "{reasons:?}"
        );
    }
}

/// Lot 282: the same arm vouched for by another kind of evidence is no
/// longer one arm — the NEUTRALIZE kills as before; and a decisive cause
/// (a kernel denial) needs nobody's word.
#[test]
fn a_corroborated_or_decisive_cause_is_neutralized() {
    use nn_model::posture_types::EvidenceClass;
    let win = Duration::from_secs(30);
    let (l, rec) = ladder(NeutralizeOutcome::Contained, win);
    let t0 = Instant::now();
    let e = lone_arm(
        4735,
        vec![
            (TriggerType::RansomwareEncryption, EvidenceClass::FileSystem),
            (TriggerType::DefenseImpairment, EvidenceClass::Execution),
        ],
    );
    assert!(!e.cause.single_heuristic_arm());
    l.engage(&e, t0);
    l.tick(t0 + win + Duration::from_secs(1));
    assert!(
        rec.log().iter().any(|x| x == "neutralize:[4735]"),
        "{:?}",
        rec.log()
    );
    let (l, rec) = ladder(NeutralizeOutcome::Contained, win);
    let e = entry(Some(77), Some(TriggerType::AntiTamperDenial));
    assert!(!e.cause.single_heuristic_arm());
    l.engage(&e, t0);
    l.tick(t0 + win + Duration::from_secs(1));
    assert!(
        rec.log().iter().any(|x| x == "neutralize:[77]"),
        "{:?}",
        rec.log()
    );
    // a forced COMBAT is an administrator's word, not a heuristic
    assert!(!CombatCause::DebugForce.single_heuristic_arm());
    assert!(
        !CombatCause::AdminForce {
            signers: Vec::new()
        }
        .single_heuristic_arm()
    );
}

// ── Jump-ahead: active exfil pre-empts the INVESTIGATE deadline ──
#[test]
fn jump_ahead_on_active_exfil_preempts_deadline() {
    let (l, rec) = ladder(NeutralizeOutcome::Contained, Duration::from_secs(300));
    let t0 = Instant::now();
    l.engage(&entry(Some(555), Some(TriggerType::ConfirmedIntrusion)), t0);

    // Offender opens an outbound connection to an external dst, long
    // before the 5-minute deadline → jump straight to NEUTRALIZE.
    l.observe(
        &tcp_connect(555, [203, 0, 113, 9]),
        t0 + Duration::from_secs(2),
    );
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    assert!(
        rec.log().iter().any(|e| e == "neutralize:[555]"),
        "{:?}",
        rec.log()
    );
}

#[test]
fn jump_ahead_ignores_loopback_connect() {
    let (l, _rec) = ladder(NeutralizeOutcome::Contained, Duration::from_secs(300));
    let t0 = Instant::now();
    l.engage(&entry(Some(555), None), t0);
    // A connect to loopback is not exfil — stay in INVESTIGATE.
    l.observe(
        &tcp_connect(555, [127, 0, 0, 1]),
        t0 + Duration::from_secs(2),
    );
    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
}

// ── Jump-ahead: lateral spread attributes the child + advances ──
#[test]
fn jump_ahead_on_lateral_spread_attributes_child() {
    let (l, rec) = ladder(NeutralizeOutcome::Contained, Duration::from_secs(300));
    let t0 = Instant::now();
    l.engage(&entry(Some(700), None), t0);

    // Offender 700 spawns child 701 → child attributed + jump-ahead.
    l.observe(&spawn(701, 700), t0 + Duration::from_secs(1));
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    let off = l.offenders();
    assert!(
        off.contains(&700) && off.contains(&701),
        "spawned child must be attributed: {off:?}"
    );
    assert!(
        rec.log().iter().any(|e| e == "neutralize:[700, 701]"),
        "{:?}",
        rec.log()
    );
}

/// External audit CMB-004: a child of a process that took an offender's
/// PID after the offender exited is not the offender's child.
#[test]
fn a_child_of_a_reused_offender_pid_is_not_attributed() {
    let (l, rec) = ladder(NeutralizeOutcome::Contained, Duration::from_secs(300));
    let t0 = Instant::now();
    l.engage(&entry(Some(700), None), t0);
    // offender 700 started at 7000 (mock_ref); this parent started at 1
    l.observe(&spawn_started(701, 0, 700, 1), t0 + Duration::from_secs(1));
    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
    assert_eq!(l.offenders(), vec![700]);
    assert!(
        !rec.log().iter().any(|e| e.starts_with("neutralize")),
        "{:?}",
        rec.log()
    );
    // the offender's own child: attributed
    l.observe(
        &spawn_started(702, 0, 700, 7000),
        t0 + Duration::from_secs(2),
    );
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    assert_eq!(l.offenders(), vec![700, 702]);
}

/// External audit CMB-004: an offender's PID taken by a new child of the
/// tree after the offender exited — the new process is attributed (and
/// soft-blocked) in its place, not skipped as already known.
#[test]
fn an_offender_pid_reused_inside_the_tree_is_attributed_afresh() {
    let (l, rec) = ladder(NeutralizeOutcome::Contained, Duration::from_secs(300));
    let t0 = Instant::now();
    l.engage(&entry(Some(700), None), t0);
    l.observe(&spawn(701, 700), t0 + Duration::from_secs(1));
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    let blocks = |rec: &Recorder| rec.log().iter().filter(|e| *e == "soft_block:701").count();
    let before = blocks(&rec);
    // the same child again: known, nothing new
    l.observe(
        &spawn_started(701, 7010, 700, 7000),
        t0 + Duration::from_secs(2),
    );
    assert_eq!(blocks(&rec), before);
    // 701 exited; its PID now names a new child of 700 (another start)
    l.observe(
        &spawn_started(701, 99, 700, 7000),
        t0 + Duration::from_secs(3),
    );
    assert_eq!(blocks(&rec), before + 1, "{:?}", rec.log());
    assert_eq!(l.offenders(), vec![700, 701]);
}

// ── A later COMBAT entry while the episode runs: merged, never reset ──
#[test]
fn engage_is_idempotent_and_merges_offenders() {
    let (l, rec) = ladder(NeutralizeOutcome::Contained, Duration::from_secs(30));
    let t0 = Instant::now();
    l.engage(&entry(Some(10), Some(TriggerType::ConfirmedIntrusion)), t0);
    // The same entry again names a known process: nothing happens.
    l.engage(&entry(Some(10), Some(TriggerType::ConfirmedIntrusion)), t0);
    // A later entry naming another process merges it; does NOT reset the
    // episode or re-emit the INVESTIGATE audit. Lab PR 245: the addition
    // is signed, from and to the stage the episode is at.
    l.engage(&entry(Some(11), None), t0 + Duration::from_secs(1));
    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
    let off = l.offenders();
    assert!(off.contains(&10) && off.contains(&11), "{off:?}");
    let audits: Vec<_> = rec
        .log()
        .into_iter()
        .filter(|e| e.starts_with("audit:"))
        .collect();
    assert_eq!(
        audits,
        vec![
            "audit:-->INVESTIGATE".to_string(),
            "audit:INVESTIGATE->INVESTIGATE".to_string()
        ],
        "one INVESTIGATE audit, then the addition: {audits:?}"
    );
}

// ── Admin stand-down clears the episode + lifts soft egress ──
#[test]
fn stand_down_clears_episode_and_lifts_soft_egress() {
    let (l, rec) = ladder(NeutralizeOutcome::Contained, Duration::from_secs(30));
    let t0 = Instant::now();
    l.engage(&entry(Some(42), None), t0);
    l.stand_down(t0 + Duration::from_secs(1));
    assert_eq!(l.current_stage(), None);
    assert!(
        rec.log().iter().any(|e| e == "soft_clear:42"),
        "{:?}",
        rec.log()
    );
    // Idempotent: a second stand-down is a no-op.
    l.stand_down(t0 + Duration::from_secs(2));
}

// ── Idle ladder ignores ticks + events ──
#[test]
fn tick_and_observe_are_noops_when_not_engaged() {
    let (l, rec) = ladder(NeutralizeOutcome::Contained, Duration::from_secs(1));
    let t0 = Instant::now();
    l.tick(t0 + Duration::from_secs(10));
    l.observe(&tcp_connect(1, [8, 8, 8, 8]), t0);
    assert_eq!(l.current_stage(), None);
    assert!(
        rec.log().is_empty(),
        "no actions while idle: {:?}",
        rec.log()
    );
}

// ── Two drivers (observe jump-ahead + tick) neutralize at most once ──
//
// Fix-A property: drive_to mutates the stage flags under the lock, drops
// it, then acts — so a jump-ahead (observe) and a deadline (tick) both
// targeting NEUTRALIZE converge to a SINGLE neutralization via the
// `neutralize_attempted` guard that survives the re-lock gap.
#[test]
fn jump_ahead_then_deadline_tick_neutralizes_once() {
    let win = Duration::from_secs(30);
    let (l, rec) = ladder(NeutralizeOutcome::Contained, win);
    let t0 = Instant::now();
    l.engage(&entry(Some(321), None), t0);
    // observe() jump-ahead advances to NEUTRALIZE before the deadline.
    l.observe(
        &tcp_connect(321, [198, 51, 100, 7]),
        t0 + Duration::from_secs(2),
    );
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    // A later deadline tick must NOT re-neutralize (already past INVESTIGATE).
    l.tick(t0 + win + Duration::from_secs(1));
    let neutralizes = rec
        .log()
        .into_iter()
        .filter(|e| e.starts_with("neutralize"))
        .count();
    assert_eq!(
        neutralizes, 1,
        "jump-ahead + deadline must neutralize exactly once"
    );
}

// ── Neutralize runs exactly once even on repeated ticks ──
#[test]
fn neutralize_runs_once_under_repeated_ticks() {
    let win = Duration::from_secs(10);
    let (l, rec) = ladder(NeutralizeOutcome::Contained, win);
    let t0 = Instant::now();
    l.engage(&entry(Some(77), None), t0);
    l.tick(t0 + win + Duration::from_secs(1));
    l.tick(t0 + win + Duration::from_secs(2));
    l.tick(t0 + win + Duration::from_secs(3));
    let neutralizes = rec
        .log()
        .into_iter()
        .filter(|e| e.starts_with("neutralize"))
        .count();
    assert_eq!(neutralizes, 1, "neutralize must fire exactly once");
}

// ── Guard: a host-critical offender is spared the kill, the rest are
//    neutralized, and the threat is still contained via ISOLATE ──
#[test]
fn neutralize_spares_protected_offender_and_escalates_to_isolate() {
    let win = Duration::from_secs(30);
    let mut prot = HashMap::new();
    prot.insert(4242, ProtectedReason::SshService);
    let (l, rec, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
    let t0 = Instant::now();
    l.engage(
        &entry(Some(5000), Some(TriggerType::ConfirmedIntrusion)),
        t0,
    );
    l.engage(&entry(Some(4242), None), t0); // merge the protected (sshd) offender

    // INVESTIGATE: the killable offender is soft-blocked; the protected
    // one is NOT (cutting sshd would risk operator lockout).
    assert!(
        rec.log().iter().any(|e| e == "soft_block:5000"),
        "{:?}",
        rec.log()
    );
    assert!(
        !rec.log().iter().any(|e| e == "soft_block:4242"),
        "protected offender must not be soft-blocked: {:?}",
        rec.log()
    );

    // Deadline → NEUTRALIZE: kill ONLY 5000, spare 4242, and escalate to
    // ISOLATE (4242 is uncontainable at the process level).
    l.tick(t0 + win + Duration::from_secs(1));
    assert_eq!(l.current_stage(), Some(CombatStage::Isolate));
    let log = rec.log();
    assert!(
        log.iter().any(|e| e == "neutralize:[5000]"),
        "kill only the killable offender: {log:?}"
    );
    assert!(
        !log.iter().any(|e| e.contains("4242")),
        "the protected offender must NEVER reach the actuator: {log:?}"
    );
    assert!(
        log.iter().any(|e| e == "isolate"),
        "must escalate to ISOLATE: {log:?}"
    );
    // The ISOLATE audit reason names the spared SSH service.
    let r = reasons.lock();
    assert!(
        r.iter()
            .any(|(to, reason)| to == "ISOLATE" && reason.contains("ssh-service")),
        "ISOLATE reason must name the spared process: {r:?}"
    );
    // The NEUTRALIZE record (emitted before the kill) also notes the spared
    // process — pins the fmt_protected note on the NEUTRALIZE transition.
    assert!(
        r.iter().any(|(to, reason)| to == "NEUTRALIZE"
            && reason.contains("spared")
            && reason.contains("ssh-service")),
        "NEUTRALIZE record must note the spared process: {r:?}"
    );
}

/// External audit CMB-004: an offender that has exited, its PID now held
/// by a protected process (an sshd child): not "spared" — the guard's
/// lookup by PID would judge the new holder — and no ISOLATE for it. The
/// kill reports it gone.
#[test]
fn an_exited_offender_on_a_protected_pid_is_not_spared() {
    let win = Duration::from_secs(30);
    let gone = EXITED_FROM + 1;
    let mut prot = HashMap::new();
    prot.insert(gone, ProtectedReason::SshService);
    let (l, rec, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
    let t0 = Instant::now();
    l.engage(
        &entry(Some(5000), Some(TriggerType::ConfirmedIntrusion)),
        t0,
    );
    l.engage(&entry(Some(gone), None), t0);
    l.tick(t0 + win + Duration::from_secs(1));
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    let log = rec.log();
    assert!(
        log.iter()
            .any(|e| *e == format!("neutralize:[5000, {gone}]")),
        "{log:?}"
    );
    assert!(!log.iter().any(|e| e == "isolate"), "{log:?}");
    assert!(
        !reasons.lock().iter().any(|(_, r)| r.contains("spared")),
        "{:?}",
        reasons.lock()
    );
}

// ── Guard: when EVERY offender is host-critical there is nothing to kill
//    — go straight to ISOLATE without ever calling neutralize ──
#[test]
fn neutralize_all_offenders_protected_isolates_without_killing() {
    let win = Duration::from_secs(30);
    let mut prot = HashMap::new();
    prot.insert(4242, ProtectedReason::SshService);
    prot.insert(4300, ProtectedReason::Watchdog);
    let (l, rec, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
    let t0 = Instant::now();
    l.engage(
        &entry(Some(4242), Some(TriggerType::PersistenceMechanism)),
        t0,
    );
    l.engage(&entry(Some(4300), None), t0);
    l.tick(t0 + win + Duration::from_secs(1));

    assert_eq!(l.current_stage(), Some(CombatStage::Isolate));
    let log = rec.log();
    assert!(
        !log.iter().any(|e| e.starts_with("neutralize")),
        "no kill attempt when every offender is host-critical: {log:?}"
    );
    assert!(
        !log.iter().any(|e| e.starts_with("soft_block")),
        "protected offenders are never soft-blocked: {log:?}"
    );
    assert!(log.iter().any(|e| e == "isolate"), "must isolate: {log:?}");
    let r = reasons.lock();
    assert!(
        r.iter().any(|(to, reason)| to == "ISOLATE"
            && reason.contains("ssh-service")
            && reason.contains("northnarrow-watchdog")),
        "ISOLATE reason names all spared processes: {r:?}"
    );
    // Evidence-before-enforcement invariant on the all-spared short-circuit:
    // the NEUTRALIZE dossier is still emitted, and BEFORE the ISOLATE record
    // (even though no kill runs on this path).
    let neut_idx = r.iter().position(|(to, _)| to == "NEUTRALIZE");
    let iso_idx = r.iter().position(|(to, _)| to == "ISOLATE");
    assert!(
        neut_idx.is_some(),
        "NEUTRALIZE dossier must still be recorded: {r:?}"
    );
    assert!(
        neut_idx < iso_idx,
        "NEUTRALIZE record must precede ISOLATE on the all-spared path: {r:?}"
    );
}

// ── Lot M19 (the review of #678, P1-1): an episode opened by a process
//    that is spared without escalating (a package manager, journald) keeps its NEUTRALIZE for the next
//    offender — on the first version, opening the episode as `dpkg` left a
//    later ordinary offender with a soft block only, never killed and the
//    host never isolated ──
#[test]
fn a_spared_daemon_does_not_use_up_the_episode_s_neutralize() {
    let win = Duration::from_secs(30);
    let mut prot = HashMap::new();
    prot.insert(354, ProtectedReason::PackageManager);
    let (l, rec, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
    let t0 = Instant::now();
    l.engage(&entry(Some(354), Some(TriggerType::AntiTamperDenial)), t0);
    l.tick(t0 + win + Duration::from_secs(1));
    // no NEUTRALIZE again for the daemon alone, window after window
    l.tick(t0 + 2 * win + Duration::from_secs(2));
    l.tick(t0 + 3 * win + Duration::from_secs(3));
    // one lock per read: a failing assert must not lock it again to print
    let neutralizes = || {
        let r = reasons.lock().clone();
        (r.iter().filter(|(to, _)| to == "NEUTRALIZE").count(), r)
    };
    let (n, r) = neutralizes();
    assert_eq!(n, 1, "{r:?}");
    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
    // an ordinary process acts next: the full ladder for it
    let t1 = t0 + 3 * win + Duration::from_secs(4);
    l.engage(&entry(Some(5000), Some(TriggerType::AntiTamperDenial)), t1);
    l.tick(t1 + win + Duration::from_secs(1));
    let log = rec.log();
    assert!(log.iter().any(|e| e == "neutralize:[5000]"), "{log:?}");
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    assert!(
        !log.iter().any(|e| e == "isolate"),
        "contained, no ISOLATE: {log:?}"
    );
    let (n, r) = neutralizes();
    assert_eq!(n, 2, "{r:?}");
}

// ── Lot M19 (the lab VM gate of #678): an episode with NO offender — a
//    forced COMBAT, or a trigger whose event named no process — keeps the
//    full ladder: the INVESTIGATE deadline drives the NEUTRALIZE, which
//    finds no one to contain, and the host is isolated. The first version
//    of the spared-daemon rule asked "any offender outside the spared
//    daemons" — false on an empty set — and such an episode stood at
//    INVESTIGATE for good (privileged e2e: "ladder never reached ISOLATE") ──
#[test]
fn an_episode_with_no_offender_still_escalates_to_isolate() {
    let win = Duration::from_secs(30);
    for (what, opened) in [
        ("debug force-posture", entry(None, None)),
        (
            "signed force-posture",
            CombatEntry::forced(CombatCause::AdminForce {
                signers: vec!["k".to_string()],
            }),
        ),
        (
            "a trigger with no process",
            entry(None, Some(TriggerType::AntiTamperDenial)),
        ),
    ] {
        // a guard that spares the daemons: still nothing to wait on
        let mut prot = HashMap::new();
        prot.insert(354, ProtectedReason::Journald);
        let (l, rec, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
        let t0 = Instant::now();
        l.engage(&opened, t0);
        assert_eq!(l.current_stage(), Some(CombatStage::Investigate), "{what}");
        l.tick(t0 + win + Duration::from_secs(1));
        assert_eq!(
            l.current_stage(),
            Some(CombatStage::Isolate),
            "{what}: {:?}",
            reasons.lock()
        );
        let log = rec.log();
        assert!(log.iter().any(|e| e == "neutralize:[]"), "{what}: {log:?}");
        assert!(log.iter().any(|e| e == "isolate"), "{what}: {log:?}");
    }
}

// ── Lot M19 (the lab VM gate of #678): in a COMBAT an operator forced, a
//    system daemon attributed later is spared the kill but escalates, as
//    any host-critical offender did before the lot — the operator's order
//    is not held back at INVESTIGATE by the daemon it happened to name ──
#[test]
fn a_forced_combat_with_only_a_spared_daemon_still_isolates() {
    let win = Duration::from_secs(30);
    let admin = || {
        CombatEntry::forced(CombatCause::AdminForce {
            signers: vec!["k".to_string()],
        })
    };
    for (daemon, opened) in [
        (ProtectedReason::Journald, entry(None, None)),
        (ProtectedReason::Udevd, entry(None, None)),
        (ProtectedReason::PackageManager, entry(None, None)),
        (ProtectedReason::Journald, admin()),
        (ProtectedReason::PackageManager, admin()),
    ] {
        let mut prot = HashMap::new();
        prot.insert(354, daemon);
        let (l, rec, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
        let t0 = Instant::now();
        l.engage(&opened, t0); // forced: no offender
        // a later entry names the daemon
        l.engage(&entry(Some(354), Some(TriggerType::AntiTamperDenial)), t0);
        l.tick(t0 + win + Duration::from_secs(1));
        l.tick(t0 + 2 * win + Duration::from_secs(2));
        assert_eq!(
            l.current_stage(),
            Some(CombatStage::Isolate),
            "{daemon}: {:?}",
            reasons.lock()
        );
        let log = rec.log();
        assert!(
            !log.iter().any(|e| e.starts_with("neutralize")),
            "{daemon}: the daemon is still never killed: {log:?}"
        );
        assert!(log.iter().any(|e| e == "isolate"), "{daemon}: {log:?}");
    }
    // the control: the same daemon in an episode a trigger opened stays
    // at INVESTIGATE (the rule of the lot), never isolated
    let mut prot = HashMap::new();
    prot.insert(354, ProtectedReason::Journald);
    let (l, rec, _) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
    let t0 = Instant::now();
    l.engage(&entry(Some(354), Some(TriggerType::AntiTamperDenial)), t0);
    l.tick(t0 + win + Duration::from_secs(1));
    l.tick(t0 + 2 * win + Duration::from_secs(2));
    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
    assert!(!rec.log().iter().any(|e| e == "isolate"));
}

// ── Lot M19 (the one comma rule): a system daemon the host depends on
//    (journald, udevd, a package manager) is spared the soft egress block and the kill, and NEVER pushes the
//    ladder to ISOLATE — a dirty boot had the agent net-cut the host's
//    journald ──
#[test]
fn a_system_daemon_offender_is_never_contained_and_never_isolates() {
    let win = Duration::from_secs(30);
    for daemon in [
        ProtectedReason::Journald,
        ProtectedReason::Udevd,
        ProtectedReason::PackageManager,
    ] {
        // the daemon alone: no soft block, no kill, no ISOLATE
        let mut prot = HashMap::new();
        prot.insert(354, daemon);
        let (l, rec, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
        let t0 = Instant::now();
        l.engage(&entry(Some(354), Some(TriggerType::AntiTamperDenial)), t0);
        l.tick(t0 + win + Duration::from_secs(1));
        // the review of #678 (P1-1): sparing only the daemon is not the
        // episode's NEUTRALIZE — it goes back to INVESTIGATE
        assert_eq!(
            l.current_stage(),
            Some(CombatStage::Investigate),
            "{daemon}"
        );
        let log = rec.log();
        assert!(
            !log.iter()
                .any(|e| e.starts_with("soft_block") || e.starts_with("neutralize")),
            "{daemon}: a system daemon never reaches the actuator: {log:?}"
        );
        assert!(!log.iter().any(|e| e == "isolate"), "{daemon}: {log:?}");
        assert!(
            reasons
                .lock()
                .iter()
                .any(|(to, r)| to == "NEUTRALIZE" && r.contains(daemon.as_str())),
            "{daemon}: the NEUTRALIZE record names the spared daemon: {:?}",
            reasons.lock()
        );

        // beside a killable offender: that one is killed, the host stays up
        let mut prot = HashMap::new();
        prot.insert(354, daemon);
        let (l, rec, _) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
        l.engage(&entry(Some(5000), Some(TriggerType::AntiTamperDenial)), t0);
        l.engage(&entry(Some(354), None), t0);
        l.tick(t0 + win + Duration::from_secs(1));
        assert_eq!(l.current_stage(), Some(CombatStage::Neutralize), "{daemon}");
        let log = rec.log();
        assert!(
            log.iter().any(|e| e == "neutralize:[5000]"),
            "{daemon}: {log:?}"
        );
        assert!(!log.iter().any(|e| e == "isolate"), "{daemon}: {log:?}");

        // detect-only: the killable offender would have been contained — no
        // ISOLATE for the daemon either
        let mut prot = HashMap::new();
        prot.insert(354, daemon);
        let (l, rec, _) = ladder_protected(NeutralizeOutcome::WouldHaveContained, win, prot);
        l.engage(&entry(Some(5000), Some(TriggerType::AntiTamperDenial)), t0);
        l.engage(&entry(Some(354), None), t0);
        l.tick(t0 + win + Duration::from_secs(1));
        assert_eq!(l.current_stage(), Some(CombatStage::Neutralize), "{daemon}");
        assert!(!rec.log().iter().any(|e| e == "isolate"), "{daemon}");

        // its outbound connect during INVESTIGATE (the jump-ahead): no ISOLATE
        let mut prot = HashMap::new();
        prot.insert(354, daemon);
        let (l, rec, _) =
            ladder_protected(NeutralizeOutcome::Contained, Duration::from_secs(300), prot);
        l.engage(
            &entry(Some(354), Some(TriggerType::ExfiltrationPattern)),
            t0,
        );
        l.observe(
            &tcp_connect(354, [203, 0, 113, 9]),
            t0 + Duration::from_secs(2),
        );
        assert_ne!(l.current_stage(), Some(CombatStage::Isolate), "{daemon}");
        assert!(!rec.log().iter().any(|e| e == "isolate"), "{daemon}");
    }
    // one escalating host-critical offender beside the daemon: ISOLATE as before
    let mut prot = HashMap::new();
    prot.insert(354, ProtectedReason::Journald);
    prot.insert(4242, ProtectedReason::SshService);
    let (l, rec, _) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
    let t0 = Instant::now();
    l.engage(&entry(Some(354), Some(TriggerType::AntiTamperDenial)), t0);
    l.engage(&entry(Some(4242), None), t0);
    l.tick(t0 + win + Duration::from_secs(1));
    assert_eq!(l.current_stage(), Some(CombatStage::Isolate));
    assert!(rec.log().iter().any(|e| e == "isolate"));
}

// ── Guard: engage skips soft-egress on a protected offender WITHOUT a
//    spurious immediate isolation (INVESTIGATE keeps the network up) ──
#[test]
fn engage_skips_soft_egress_on_protected_offender_no_escalation() {
    let mut prot = HashMap::new();
    prot.insert(1, ProtectedReason::Init);
    let (l, rec, _reasons) =
        ladder_protected(NeutralizeOutcome::Contained, Duration::from_secs(30), prot);
    l.engage(
        &entry(Some(1), Some(TriggerType::ConfirmedIntrusion)),
        Instant::now(),
    );

    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
    let log = rec.log();
    assert!(
        !log.iter().any(|e| e.starts_with("soft_block")),
        "PID 1 must not be soft-blocked: {log:?}"
    );
    assert!(
        !log.iter().any(|e| e == "isolate"),
        "engage must NOT isolate at INVESTIGATE: {log:?}"
    );
}

// ── Guard: a protected offender that actively exfiltrates jump-aheads
//    straight to ISOLATE (observe → drive_to path, kill refused) ──
#[test]
fn jump_ahead_on_protected_offender_escalates_to_isolate() {
    let mut prot = HashMap::new();
    prot.insert(4242, ProtectedReason::SshService);
    let (l, rec, _reasons) =
        ladder_protected(NeutralizeOutcome::Contained, Duration::from_secs(300), prot);
    let t0 = Instant::now();
    l.engage(
        &entry(Some(4242), Some(TriggerType::ExfiltrationPattern)),
        t0,
    );
    // sshd (protected) actively exfiltrates → jump-ahead → cannot kill it
    // → straight to ISOLATE.
    l.observe(
        &tcp_connect(4242, [203, 0, 113, 9]),
        t0 + Duration::from_secs(2),
    );
    assert_eq!(l.current_stage(), Some(CombatStage::Isolate));
    let log = rec.log();
    assert!(
        !log.iter().any(|e| e.starts_with("neutralize")),
        "protected offender is never killed: {log:?}"
    );
    assert!(log.iter().any(|e| e == "isolate"), "{log:?}");
}

// ── External audit POS-001 (NN-AUD-002): ISOLATE only in a locked COMBAT ──
#[test]
fn isolation_waits_for_a_locked_combat() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let win = Duration::from_secs(30);
    let (l, rec) = ladder(
        NeutralizeOutcome::Uncontainable {
            reason: "respawns via supervisor".to_string(),
        },
        win,
    );
    let locked = Arc::new(AtomicBool::new(false));
    let l = l.with_isolation_gate({
        let locked = Arc::clone(&locked);
        move || locked.load(Ordering::SeqCst)
    });
    let t0 = Instant::now();
    l.engage(
        &entry(Some(1234), Some(TriggerType::ExfiltrationPattern)),
        t0,
    );
    l.tick(t0 + win + Duration::from_secs(1));
    l.tick(t0 + win + Duration::from_secs(6));

    // Heuristic COMBAT: the offender is neutralized, the isolation it
    // would have escalated to is refused (recorded once), and the host
    // stays on the network.
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    let log = rec.log();
    assert!(log.iter().any(|e| e.starts_with("neutralize")), "{log:?}");
    assert!(!log.iter().any(|e| e == "isolate"), "{log:?}");
    assert_eq!(
        log.iter()
            .filter(|e| *e == "audit:NEUTRALIZE->NEUTRALIZE")
            .count(),
        1,
        "the refusal is recorded once: {log:?}"
    );

    // The posture locks COMBAT on later evidence: the next tick isolates,
    // once, evidence first.
    locked.store(true, Ordering::SeqCst);
    l.tick(t0 + win + Duration::from_secs(11));
    l.tick(t0 + win + Duration::from_secs(16));
    assert_eq!(l.current_stage(), Some(CombatStage::Isolate));
    let log = rec.log();
    assert_eq!(log.iter().filter(|e| *e == "isolate").count(), 1, "{log:?}");
    let audit_idx = log
        .iter()
        .position(|e| e == "audit:NEUTRALIZE->ISOLATE")
        .expect("ISOLATE stage audit must be recorded");
    let isolate_idx = log.iter().position(|e| e == "isolate").unwrap();
    assert!(audit_idx < isolate_idx, "{log:?}");
}

/// External audit POS-001: an unlocked COMBAT that decays stands the
/// ladder down; a deferred isolation does not survive it.
#[test]
fn stand_down_drops_a_deferred_isolation() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let win = Duration::from_secs(30);
    let (l, rec) = ladder(
        NeutralizeOutcome::Uncontainable {
            reason: "respawns via supervisor".to_string(),
        },
        win,
    );
    let locked = Arc::new(AtomicBool::new(false));
    let l = l.with_isolation_gate({
        let locked = Arc::clone(&locked);
        move || locked.load(Ordering::SeqCst)
    });
    let t0 = Instant::now();
    l.engage(
        &entry(Some(1234), Some(TriggerType::ExfiltrationPattern)),
        t0,
    );
    l.tick(t0 + win + Duration::from_secs(1));
    l.stand_down(t0 + win + Duration::from_secs(2));
    locked.store(true, Ordering::SeqCst);
    l.tick(t0 + win + Duration::from_secs(6));
    assert_eq!(l.current_stage(), None);
    assert!(!rec.log().iter().any(|e| e == "isolate"), "{:?}", rec.log());
}

// ── External audit CMB-007 / 011 / 012 / 014 / 010: the ladder worker ──

/// Which call of [`HeldActuator`] waits for the test.
#[derive(Clone, Copy, PartialEq)]
enum Held {
    Neutralize,
    Isolate,
    SoftBlock(u32),
}

/// An actuator whose `held` call waits until the test lets it go.
struct HeldActuator {
    rec: Recorder,
    hold: Mutex<std::sync::mpsc::Receiver<()>>,
    held: Held,
    neutralize_outcome: NeutralizeOutcome,
}

impl HeldActuator {
    fn wait_if(&self, call: Held, name: &str) {
        if self.held == call {
            self.rec.push(format!("{name}:start"));
            let _ = self.hold.lock().recv_timeout(Duration::from_secs(10));
        }
    }
}

impl CombatActuator<TestHost> for HeldActuator {
    fn identify(&self, pid: u32, _start_ns: u64, _seen_ns: u64) -> Arc<ProcRef> {
        mock_ref(pid)
    }
    fn same_process(&self, target: &ProcRef, start_ns: u64) -> bool {
        mock_same_process(target, start_ns)
    }
    fn soft_egress_block(&self, target: &ProcRef) -> SoftBlock {
        let pid = target.pid();
        self.wait_if(Held::SoftBlock(pid), &format!("soft_block:{pid}"));
        self.rec.push(format!("soft_block:{pid}"));
        SoftBlock::Blocked
    }
    fn soft_egress_clear(&self, target: &ProcRef) {
        self.rec.push(format!("soft_clear:{}", target.pid()));
    }
    fn neutralize(&self, offenders: &[Arc<ProcRef>]) -> NeutralizeReport {
        self.wait_if(Held::Neutralize, "neutralize");
        self.rec
            .push(format!("neutralize:{:?}", pids_of(offenders)));
        NeutralizeReport::uniform(&pids_of(offenders), &self.neutralize_outcome)
    }
    fn isolate(&self) -> IsolateOutcome {
        self.wait_if(Held::Isolate, "isolate");
        self.rec.push("isolate".to_string());
        isolated()
    }
    fn is_dry_run(&self) -> bool {
        false
    }
}

fn held_ladder(
    held: Held,
    neutralize: NeutralizeOutcome,
) -> (Arc<CombatLadder>, Recorder, std::sync::mpsc::SyncSender<()>) {
    let rec = Recorder::new();
    let (tx, rx) = std::sync::mpsc::sync_channel(4);
    let l = CombatLadder::new(
        Box::new(HeldActuator {
            rec: rec.clone(),
            hold: Mutex::new(rx),
            held,
            neutralize_outcome: neutralize,
        }),
        Box::new(MockEvidence { rec: rec.clone() }),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    )
    .with_worker();
    (Arc::new(l), rec, tx)
}

/// Wait until the log holds `entry` (the worker runs on its own thread).
fn wait_for(rec: &Recorder, entry: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !rec.log().iter().any(|e| e == entry) {
        assert!(
            std::time::Instant::now() < deadline,
            "never logged {entry}: {:?}",
            rec.log()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// External audit CMB-007: a NEUTRALIZE in progress does not hold up the
/// event path — the side effects run on the worker.
#[test]
fn observe_returns_while_neutralize_runs() {
    let (l, rec, go) = held_ladder(Held::Neutralize, NeutralizeOutcome::Contained);
    let t0 = Instant::now();
    l.engage(&entry(Some(100), None), t0);
    l.observe(&spawn(101, 100), t0); // jump-ahead
    wait_for(&rec, "neutralize:start");
    let start = std::time::Instant::now();
    for i in 0..200 {
        l.observe(&spawn(5000 + i, 1), t0);
        l.observe(&tcp_connect(100, [8, 8, 8, 8]), t0);
        l.tick(t0 + Duration::from_secs(60));
    }
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "the event path waited on the actuator: {:?}",
        start.elapsed()
    );
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    go.send(()).unwrap();
    wait_for(&rec, "neutralize:[100, 101]");
    // one NEUTRALIZE, however many advances were asked for meanwhile
    std::thread::sleep(Duration::from_millis(50));
    let kills = rec
        .log()
        .iter()
        .filter(|e| e.starts_with("neutralize:["))
        .count();
    assert_eq!(kills, 1, "{:?}", rec.log());
}

/// External audit CMB-012: the stand-down runs after an ISOLATE already
/// under way, and the release waits for it — the isolation cannot land
/// after the release lifted it.
#[test]
fn stand_down_orders_after_an_in_flight_isolate() {
    let (l, rec, go) = held_ladder(
        Held::Isolate,
        NeutralizeOutcome::Uncontainable {
            reason: "respawning".into(),
        },
    );
    let t0 = Instant::now();
    l.engage(&entry(Some(100), None), t0);
    l.tick(t0 + Duration::from_secs(31));
    wait_for(&rec, "isolate:start");
    let releaser = {
        let l = Arc::clone(&l);
        let rec = rec.clone();
        std::thread::spawn(move || {
            l.stand_down_and_wait(t0 + Duration::from_secs(32), Duration::from_secs(10));
            rec.push("released");
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        !rec.log().iter().any(|e| e == "released"),
        "the release must wait for the in-flight isolate: {:?}",
        rec.log()
    );
    assert_eq!(l.current_stage(), None, "the decision is immediate");
    go.send(()).unwrap();
    releaser.join().unwrap();
    let log = rec.log();
    let pos = |e: &str| log.iter().position(|x| x == e).unwrap_or(usize::MAX);
    assert!(pos("isolate") < pos("soft_clear:100"), "{log:?}");
    assert!(pos("soft_clear:100") < pos("released"), "{log:?}");
}

/// External audit CMB-012: a step queued for an episode that has since
/// closed is dropped; a block that finished after the close is released.
#[test]
fn a_step_from_a_past_episode_is_dropped() {
    let (l, rec, go) = held_ladder(Held::SoftBlock(100), NeutralizeOutcome::Contained);
    let t0 = Instant::now();
    l.engage(&entry(Some(100), None), t0);
    wait_for(&rec, "soft_block:100:start");
    l.engage(&entry(Some(101), None), t0); // queued for episode 1
    l.stand_down(t0 + Duration::from_secs(1)); // episode closes
    go.send(()).unwrap();
    wait_for(&rec, "soft_clear:100");
    std::thread::sleep(Duration::from_millis(50));
    let log = rec.log();
    assert!(
        !log.iter().any(|e| e == "soft_block:101"),
        "the closed episode's step must not run: {log:?}"
    );
}

/// External audit CMB-011: attribution stops at the cap; past it the
/// tree is not containable process by process and the ladder escalates.
#[test]
fn spread_attribution_is_capped_and_escalates() {
    let rec = Recorder::new();
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: rec.clone(),
            neutralize_outcome: NeutralizeOutcome::Contained,
            failing_blocks: Vec::new(),
            partial_blocks: Vec::new(),
            isolate_plan: Default::default(),
        }),
        Box::new(MockEvidence { rec: rec.clone() }),
        Box::new(NoProtectedProcs),
        LadderConfig {
            max_offenders: 3,
            ..LadderConfig::default()
        },
    );
    let t0 = Instant::now();
    l.engage(&entry(Some(100), None), t0);
    l.observe(&spawn(101, 100), t0); // jump-ahead: NEUTRALIZE, contained
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    l.observe(&spawn(102, 101), t0); // third offender: soft-blocked
    assert!(rec.log().iter().any(|e| e == "soft_block:102"));
    assert!(!rec.log().iter().any(|e| e == "isolate"));
    l.observe(&spawn(103, 102), t0); // past the cap
    l.observe(&spawn(104, 102), t0);
    assert_eq!(l.offenders(), vec![100, 101, 102]);
    let log = rec.log();
    assert_eq!(log.iter().filter(|e| *e == "isolate").count(), 1, "{log:?}");
    assert!(
        log.iter().any(|e| e == "audit:NEUTRALIZE->ISOLATE"),
        "{log:?}"
    );
    assert!(
        !log.iter()
            .any(|e| e == "soft_block:103" || e == "soft_block:104")
    );
}

/// External audit CMB-014: a soft block that did not take effect is in
/// the INVESTIGATE evidence, and the episode's window is the short one.
#[test]
fn a_failed_soft_block_is_recorded_and_shortens_investigate() {
    let rec = Recorder::new();
    let reasons = ReasonEvidence(Arc::new(Mutex::new(Vec::new())));
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: rec.clone(),
            neutralize_outcome: NeutralizeOutcome::Contained,
            failing_blocks: vec![100],
            partial_blocks: Vec::new(),
            isolate_plan: Default::default(),
        }),
        Box::new(reasons.clone()),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    );
    let t0 = Instant::now();
    l.engage(&entry(Some(100), None), t0);
    let r = reasons.0.lock().clone();
    assert!(
        r[0].0 == "INVESTIGATE" && r[0].1.contains("100 FAILED (no nft)"),
        "{r:?}"
    );
    l.tick(t0 + Duration::from_secs(9));
    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
    l.tick(t0 + Duration::from_secs(10));
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    assert!(rec.log().iter().any(|e| e == "neutralize:[100]"));
    let r = reasons.0.lock().clone();
    assert!(r[1].1.contains("shortened"), "{r:?}");
}

/// Lot 312 (review F2): a partial soft block — new sockets dropped, the
/// ones opened before the move not — is no success: the INVESTIGATE row
/// says so and the window is the short one; the process was moved, so the
/// stand-down releases it like a block.
#[test]
fn a_partial_soft_block_shortens_investigate_and_is_released() {
    let rec = Recorder::new();
    let reasons = ReasonEvidence(Arc::new(Mutex::new(Vec::new())));
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: rec.clone(),
            neutralize_outcome: NeutralizeOutcome::Contained,
            failing_blocks: Vec::new(),
            partial_blocks: vec![100],
            isolate_plan: Default::default(),
        }),
        Box::new(reasons.clone()),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    );
    let t0 = Instant::now();
    l.engage(&entry(Some(100), None), t0);
    let r = reasons.0.lock().clone();
    assert!(
        r[0].0 == "INVESTIGATE"
            && r[0]
                .1
                .contains("100 FAILED (PARTIAL: 2 inet socket(s) opened before the move)"),
        "{r:?}"
    );
    assert!(
        !rec.log().iter().any(|e| e == "soft_clear:100"),
        "kept blocked until the stand-down: {:?}",
        rec.log()
    );
    l.stand_down(t0 + Duration::from_secs(1));
    assert!(
        rec.log().iter().any(|e| e == "soft_clear:100"),
        "{:?}",
        rec.log()
    );
    // and the window is the short one
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: Recorder::new(),
            neutralize_outcome: NeutralizeOutcome::Contained,
            failing_blocks: Vec::new(),
            partial_blocks: vec![100],
            isolate_plan: Default::default(),
        }),
        Box::new(ReasonEvidence(Arc::new(Mutex::new(Vec::new())))),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    );
    l.engage(&entry(Some(100), None), t0);
    l.tick(t0 + Duration::from_secs(10));
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
}

/// External audit CMB-014: an offender attributed after the INVESTIGATE
/// record whose block fails is in a signed record of its own, the window
/// shortened once per episode. Lab PR 245: an offender a later COMBAT
/// entry names has the record of its addition, which carries its block.
#[test]
fn a_failed_block_after_the_investigate_record_is_recorded() {
    let reasons = ReasonEvidence(Arc::new(Mutex::new(Vec::new())));
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: Recorder::new(),
            neutralize_outcome: NeutralizeOutcome::Contained,
            failing_blocks: vec![100, 101],
            partial_blocks: Vec::new(),
            isolate_plan: Default::default(),
        }),
        Box::new(reasons.clone()),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    );
    let t0 = Instant::now();
    l.engage(&entry(None, None), t0); // a forced COMBAT: no offender
    l.engage(&entry(Some(100), None), t0);
    l.engage(&entry(Some(101), None), t0);
    let r = reasons.0.lock().clone();
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(
        r[1].0 == "INVESTIGATE"
            && r[1].1.contains("offender 100 added")
            && r[1].1.contains("100 FAILED")
            && r[1].1.contains("10 s"),
        "{r:?}"
    );
    assert!(
        r[2].1.contains("101 FAILED") && !r[2].1.contains("shortened"),
        "the window is shortened once: {r:?}"
    );
}

/// External audit CMB-014: a child an offender spawned after INVESTIGATE
/// whose block fails gets a signed record of its own — once per episode.
#[test]
fn a_failed_block_of_a_spread_child_is_recorded_once() {
    let reasons = ReasonEvidence(Arc::new(Mutex::new(Vec::new())));
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: Recorder::new(),
            neutralize_outcome: NeutralizeOutcome::Contained,
            failing_blocks: vec![102, 103],
            partial_blocks: Vec::new(),
            isolate_plan: Default::default(),
        }),
        Box::new(reasons.clone()),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    );
    let t0 = Instant::now();
    l.engage(&entry(Some(100), Some(TriggerType::ConfirmedIntrusion)), t0);
    l.observe(&spawn(101, 100), t0); // jump-ahead: NEUTRALIZE
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    l.observe(&spawn(102, 100), t0);
    l.observe(&spawn(103, 100), t0);
    let r = reasons.0.lock().clone();
    let failed: Vec<_> = r.iter().filter(|(_, why)| why.contains("FAILED")).collect();
    assert_eq!(failed.len(), 1, "{r:?}");
    assert!(
        failed[0].0 == "NEUTRALIZE" && failed[0].1.contains("soft egress: 102 FAILED"),
        "{r:?}"
    );
}

/// External audit CMB-010: the stand-down releases what the episode
/// blocked — not a spared host-critical offender, not one whose block
/// failed.
#[test]
fn stand_down_releases_only_what_this_episode_blocked() {
    let rec = Recorder::new();
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: rec.clone(),
            neutralize_outcome: NeutralizeOutcome::Contained,
            failing_blocks: vec![8],
            partial_blocks: Vec::new(),
            isolate_plan: Default::default(),
        }),
        Box::new(MockEvidence { rec: rec.clone() }),
        Box::new(StubProtected(HashMap::from([(
            7,
            ProtectedReason::SshService,
        )]))),
        LadderConfig::default(),
    );
    let t0 = Instant::now();
    l.engage(&entry(Some(9), None), t0);
    l.engage(&entry(Some(7), None), t0);
    l.engage(&entry(Some(8), None), t0);
    assert_eq!(l.offenders(), vec![7, 8, 9]);
    l.stand_down(t0 + Duration::from_secs(1));
    let clears: Vec<_> = rec
        .log()
        .into_iter()
        .filter(|e| e.starts_with("soft_clear:"))
        .collect();
    assert_eq!(clears, vec!["soft_clear:9".to_string()]);
}

// ── Lab PR 217 (capability C17): truthful NEUTRALIZE / ISOLATE outcomes ──

/// Evidence that keeps every action outcome, for the tests below.
#[derive(Clone, Default)]
struct OutcomeEvidence(Arc<Mutex<Vec<ActionOutcome>>>);

impl LadderEvidence for OutcomeEvidence {
    fn record_stage(&self, _: &StageTransition) -> Result<(), Unrecorded> {
        Ok(())
    }
    fn record_outcome(&self, o: &ActionOutcome) -> Result<(), Unrecorded> {
        self.0.lock().push(o.clone());
        Ok(())
    }
}

/// An actuator whose NEUTRALIZE cannot contain the FIRST offender it is
/// handed and contains the others — the case that stopped the old loop.
struct FirstUncontained {
    rec: Recorder,
}

impl CombatActuator<TestHost> for FirstUncontained {
    fn identify(&self, pid: u32, _start_ns: u64, _seen_ns: u64) -> Arc<ProcRef> {
        mock_ref(pid)
    }
    fn same_process(&self, target: &ProcRef, start_ns: u64) -> bool {
        mock_same_process(target, start_ns)
    }
    fn soft_egress_block(&self, _: &ProcRef) -> SoftBlock {
        SoftBlock::Blocked
    }
    fn soft_egress_clear(&self, _: &ProcRef) {}
    fn neutralize(&self, offenders: &[Arc<ProcRef>]) -> NeutralizeReport {
        self.rec
            .push(format!("neutralize:{:?}", pids_of(offenders)));
        let mut report =
            NeutralizeReport::uniform(&pids_of(offenders), &NeutralizeOutcome::Contained);
        report.offenders[0].containment = Containment::NotContained;
        report.offenders[0].kill = "kill outcome PermissionDenied { errno: 1 }".to_string();
        report
    }
    fn isolate(&self) -> IsolateOutcome {
        self.rec.push("isolate".to_string());
        isolated()
    }
    fn is_dry_run(&self) -> bool {
        false
    }
}

/// Lab PR 217: NEUTRALIZE's signed outcome covers every offender — the one
/// it could not contain and the ones after it — and the ladder escalates.
#[test]
fn neutralize_signs_an_outcome_for_every_offender() {
    let rec = Recorder::new();
    let ev = OutcomeEvidence::default();
    let l = CombatLadder::new(
        Box::new(FirstUncontained { rec: rec.clone() }),
        Box::new(ev.clone()),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    );
    let t0 = Instant::now();
    l.engage(&entry(Some(100), Some(TriggerType::ConfirmedIntrusion)), t0);
    l.engage(&entry(Some(101), None), t0);
    l.engage(&entry(Some(102), None), t0);
    l.tick(t0 + Duration::from_secs(31));
    assert!(
        rec.log().iter().any(|e| e == "neutralize:[100, 101, 102]"),
        "{:?}",
        rec.log()
    );
    let outcomes = ev.0.lock().clone();
    let n = outcomes
        .iter()
        .find(|o| o.stage == CombatStage::Neutralize)
        .expect("a signed NEUTRALIZE outcome");
    assert!(!n.success());
    assert_eq!(n.action, "kill+quarantine");
    let rows = n.detail["offenders"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{:?}", n.detail);
    assert_eq!(rows[0]["pid"], 100);
    assert_eq!(rows[0]["contained"], false);
    assert_eq!(rows[1]["contained"], true);
    assert_eq!(rows[2]["contained"], true);
    assert!(
        n.summary.contains("2 contained, 1 NOT contained"),
        "{}",
        n.summary
    );
    assert!(n.summary.contains("pid 100"), "{}", n.summary);
    // the uncontained offender escalates to ISOLATE, whose outcome follows
    assert_eq!(l.current_stage(), Some(CombatStage::Isolate));
    assert!(
        outcomes
            .iter()
            .any(|o| o.stage == CombatStage::Isolate && o.success())
    );
}

/// A ladder whose isolations report `plan` in order (then success).
fn ladder_with_isolate_plan(
    plan: Vec<IsolateOutcome>,
) -> (CombatLadder, Recorder, OutcomeEvidence) {
    let rec = Recorder::new();
    let ev = OutcomeEvidence::default();
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: rec.clone(),
            neutralize_outcome: NeutralizeOutcome::Uncontainable {
                reason: "respawns".to_string(),
            },
            failing_blocks: Vec::new(),
            partial_blocks: Vec::new(),
            isolate_plan: Mutex::new(plan.into()),
        }),
        Box::new(ev.clone()),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    );
    (l, rec, ev)
}

fn failed_v4() -> IsolateOutcome {
    IsolateOutcome::Applied(IsolationReport {
        v4: FamilyOutcome::Failed("iptables-restore exited 4".to_string()),
        v6: FamilyOutcome::Done,
    })
}

fn failed_v6() -> IsolateOutcome {
    IsolateOutcome::Applied(IsolationReport {
        v4: FamilyOutcome::Done,
        v6: FamilyOutcome::Failed("ip6tables-restore exited 1".to_string()),
    })
}

fn isolates(rec: &Recorder) -> usize {
    rec.log().iter().filter(|e| *e == "isolate").count()
}

/// Lab PR 217 (capability C17): an ISOLATE whose iptables did not take is
/// not done — the stage stays where it was, the failure is signed — and it
/// is retried after its wait; a partial one (IPv4 isolated, IPv6 not)
/// moves the stage to ISOLATE and is retried for the family left. It used
/// to be marked done before it ran, logged, and never retried.
#[test]
fn a_failed_isolate_is_not_done_and_is_retried() {
    let (l, rec, ev) = ladder_with_isolate_plan(vec![failed_v4(), failed_v6()]);
    let t0 = Instant::now();
    l.engage(
        &entry(Some(1234), Some(TriggerType::PersistenceMechanism)),
        t0,
    );
    let t1 = t0 + Duration::from_secs(31);
    l.tick(t1);
    assert_eq!(isolates(&rec), 1);
    assert_eq!(
        l.current_stage(),
        Some(CombatStage::Neutralize),
        "the host is not isolated: the stage does not say ISOLATE"
    );
    {
        let o = ev.0.lock();
        let last = o.last().unwrap();
        assert_eq!(last.stage, CombatStage::Isolate);
        assert!(!last.success());
        assert!(last.summary.contains("attempt 1 of 3"), "{}", last.summary);
        assert!(last.summary.contains("IPv4: FAILED"), "{}", last.summary);
        assert_eq!(last.detail["retry_in_secs"], 5);
    }
    // before the wait: no retry
    l.tick(t1 + Duration::from_secs(4));
    assert_eq!(isolates(&rec), 1);
    // after it: attempt 2 — IPv4 isolated, IPv6 not
    l.tick(t1 + Duration::from_secs(5));
    assert_eq!(isolates(&rec), 2);
    assert_eq!(l.current_stage(), Some(CombatStage::Isolate));
    assert!(ev.0.lock().last().unwrap().summary.contains("IPv6: FAILED"));
    // attempt 3, 10 s later: both isolated — done, no further attempt
    l.tick(t1 + Duration::from_secs(15));
    assert_eq!(isolates(&rec), 3);
    let last = ev.0.lock().last().unwrap().clone();
    assert!(last.success(), "{}", last.summary);
    assert!(last.summary.contains("attempt 3 of 3"), "{}", last.summary);
    for s in [30, 60, 120] {
        l.tick(t1 + Duration::from_secs(s));
    }
    assert_eq!(isolates(&rec), 3);
}

/// Lab PR 217: the retries are bounded — after the last attempt fails the
/// ladder stops, the failure is signed as final, and the stage still does
/// not claim an isolation.
#[test]
fn isolate_retries_are_bounded() {
    let (l, rec, ev) = ladder_with_isolate_plan(vec![failed_v4(), failed_v4(), failed_v4()]);
    let t0 = Instant::now();
    l.engage(
        &entry(Some(1234), Some(TriggerType::PersistenceMechanism)),
        t0,
    );
    let t1 = t0 + Duration::from_secs(31);
    l.tick(t1);
    for s in [5, 15, 30, 60, 300] {
        l.tick(t1 + Duration::from_secs(s));
    }
    assert_eq!(isolates(&rec), 3, "{:?}", rec.log());
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    let o = ev.0.lock();
    let isolate: Vec<_> = o
        .iter()
        .filter(|x| x.stage == CombatStage::Isolate)
        .collect();
    assert_eq!(isolate.len(), 3);
    assert!(isolate.iter().all(|x| !x.success()));
    assert!(
        isolate[2].detail["retry_in_secs"].is_null(),
        "no further retry"
    );
}

/// Lab PR 217: IPv4 isolated and IPv6 unavailable on this host (no
/// ip6tables): not retried — a retry would not change it — but the row is
/// not a success either: it names the hole.
#[test]
fn an_unavailable_family_is_a_hole_not_a_success() {
    let (l, rec, ev) = ladder_with_isolate_plan(vec![IsolateOutcome::Applied(IsolationReport {
        v4: FamilyOutcome::Done,
        v6: FamilyOutcome::Unavailable("no `ip6tables` in /usr/sbin, /usr/bin, /sbin, /bin".into()),
    })]);
    let t0 = Instant::now();
    l.engage(&entry(Some(1234), None), t0);
    let t1 = t0 + Duration::from_secs(31);
    l.tick(t1);
    for s in [5, 15, 60] {
        l.tick(t1 + Duration::from_secs(s));
    }
    assert_eq!(isolates(&rec), 1, "not retried");
    assert_eq!(l.current_stage(), Some(CombatStage::Isolate));
    let o = ev.0.lock();
    let last = o.last().unwrap();
    assert!(!last.success(), "an IPv6 hole is not a success");
    assert!(
        last.summary.contains("IPv6: unavailable"),
        "{}",
        last.summary
    );
    assert!(last.detail["retry_in_secs"].is_null());
}

/// Lab PR 217: an isolation that cannot be applied (detect-only, no
/// isolator) is recorded as not applied, once, and not retried.
#[test]
fn an_isolation_not_applied_is_recorded_and_not_retried() {
    let (l, rec, ev) = ladder_with_isolate_plan(vec![IsolateOutcome::NotApplied(
        "detect-only: iptables NOT applied".to_string(),
    )]);
    let t0 = Instant::now();
    l.engage(&entry(Some(1234), None), t0);
    let t1 = t0 + Duration::from_secs(31);
    l.tick(t1);
    for s in [5, 15, 60] {
        l.tick(t1 + Duration::from_secs(s));
    }
    assert_eq!(isolates(&rec), 1);
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    let o = ev.0.lock();
    let last = o.last().unwrap();
    assert!(!last.success());
    assert!(last.summary.contains("not applied"), "{}", last.summary);
}

/// Lab PR 222: the NEUTRALIZE hook hears the contained offenders after the
/// kill, and nothing when the kill did not contain them.
#[test]
fn the_neutralize_hook_hears_the_contained_offenders_only() {
    for (outcome, expected) in [
        (NeutralizeOutcome::Contained, vec![vec![900u32, 901]]),
        (
            NeutralizeOutcome::Uncontainable {
                reason: "respawned".into(),
            },
            vec![],
        ),
    ] {
        let heard: Arc<Mutex<Vec<Vec<u32>>>> = Arc::new(Mutex::new(Vec::new()));
        let (l, rec) = ladder(outcome, Duration::from_secs(30));
        let l = {
            let heard = Arc::clone(&heard);
            let rec = rec.clone();
            l.with_neutralize_hook(Box::new(move |refs| {
                rec.push("hook");
                heard.lock().push(pids_of(refs));
            }))
        };
        let t0 = Instant::now();
        l.engage(&entry(Some(900), Some(TriggerType::ConfirmedIntrusion)), t0);
        l.engage(&entry(Some(901), None), t0);
        l.tick(t0 + Duration::from_secs(31));
        assert_eq!(*heard.lock(), expected);
        let log = rec.log();
        if let Some(h) = log.iter().position(|e| e == "hook") {
            let n = log
                .iter()
                .position(|e| e.starts_with("neutralize"))
                .unwrap();
            assert!(n < h, "the hook runs after the kill: {log:?}");
        }
    }
}

/// Review of #482: a ladder whose worker cannot start never runs its steps
/// on the caller (the decision thread, whose filter refuses the kills and
/// the chain writes): they wait in the queue, a signed degradation
/// (`combat_ladder`) says so, and the tick starts the worker — which runs
/// them, on its own thread.
#[test]
fn a_ladder_whose_worker_is_missing_runs_nothing_on_the_caller() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let rec = Recorder::new();
    let said: Arc<Mutex<Vec<String>>> = Arc::default();
    let s2 = Arc::clone(&said);
    let fail = Arc::new(AtomicU32::new(1));
    let f = Arc::clone(&fail);
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: rec.clone(),
            neutralize_outcome: NeutralizeOutcome::Contained,
            failing_blocks: Vec::new(),
            partial_blocks: Vec::new(),
            isolate_plan: Default::default(),
        }),
        Box::new(MockEvidence { rec: rec.clone() }),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    )
    .with_degradation_report(Arc::new(move |src: &str, d: &str| {
        s2.lock().push(format!("{src}: {d}"))
    }))
    .with_worker_spawned_by(Arc::new(
        move |name: &str, body: Box<dyn FnOnce() + Send>| {
            if f.load(Ordering::SeqCst) > 0 {
                f.fetch_sub(1, Ordering::SeqCst);
                return Err(std::io::Error::other("EAGAIN"));
            }
            std::thread::Builder::new()
                .name(name.to_string())
                .spawn(body)
        },
    ));
    let t0 = Instant::now();
    l.engage(&entry(Some(100), None), t0);
    l.observe(&spawn(101, 100), t0); // jump-ahead: a NEUTRALIZE
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        rec.log()
            .iter()
            .all(|e| !e.starts_with("neutralize") && !e.starts_with("soft_block")),
        "a step ran on the caller: {:?}",
        rec.log()
    );
    assert!(
        said.lock()
            .iter()
            .any(|d| d.starts_with("combat_ladder: the nn-combat-ladder thread could not start")),
        "{:?}",
        said.lock()
    );
    // the tick (a runtime thread in the agent) starts it; the queued steps run
    l.tick(t0);
    wait_for(&rec, "neutralize:[100, 101]");
}

/// Lot 370 (F10-1): under the gate (the `alpha` profile, detect-only)
/// NEUTRALIZE kills and quarantines nothing. Its signed outcome is a
/// would-have — "would have contained 2", no offender `contained` — never
/// `success`; the copy-on-first-write guard is not told of a containment;
/// the ladder decides as a containment would (no ISOLATE). On main the row
/// read `success`, "2 contained", and the hook ran.
#[test]
fn detect_only_neutralize_signs_a_would_have_not_a_success() {
    let rec = Recorder::new();
    let ev = OutcomeEvidence::default();
    let heard: Arc<Mutex<Vec<Vec<u32>>>> = Arc::default();
    let l = CombatLadder::new(
        Box::new(MockActuator {
            rec: rec.clone(),
            neutralize_outcome: NeutralizeOutcome::WouldHaveContained,
            failing_blocks: Vec::new(),
            partial_blocks: Vec::new(),
            isolate_plan: Default::default(),
        }),
        Box::new(ev.clone()),
        Box::new(NoProtectedProcs),
        LadderConfig::default(),
    )
    .with_neutralize_hook({
        let heard = Arc::clone(&heard);
        Box::new(move |refs| heard.lock().push(pids_of(refs)))
    });
    let t0 = Instant::now();
    l.engage(&entry(Some(900), Some(TriggerType::ConfirmedIntrusion)), t0);
    l.engage(&entry(Some(901), None), t0);
    l.tick(t0 + Duration::from_secs(31));
    let outcomes = ev.0.lock().clone();
    assert_eq!(outcomes.len(), 1, "NEUTRALIZE only: {outcomes:?}");
    let n = &outcomes[0];
    assert_eq!(n.stage, CombatStage::Neutralize);
    assert_eq!(n.result, OutcomeResult::WouldHave, "{}", n.summary);
    assert!(!n.success());
    assert!(
        n.result_text()
            .starts_with("would_have: detect-only: would have contained 2"),
        "{}",
        n.result_text()
    );
    assert!(n.summary.contains("none contained"), "{}", n.summary);
    for row in n.detail["offenders"].as_array().unwrap() {
        assert_eq!(row["contained"], false, "{row}");
        assert_eq!(row["would_have"], true, "{row}");
    }
    assert!(heard.lock().is_empty(), "the hook heard {:?}", heard.lock());
    assert_eq!(isolates(&rec), 0, "{:?}", rec.log());
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
}

/// Lot 370 (F10-1): ISOLATE under the gate is decided and not applied — a
/// would-have row, not retried (it read `failure: not applied`).
#[test]
fn detect_only_isolate_signs_a_would_have() {
    let (l, rec, ev) = ladder_with_isolate_plan(vec![IsolateOutcome::WouldHave(
        "detect-only: iptables NOT applied (no enforcement)".to_string(),
    )]);
    let t0 = Instant::now();
    l.engage(&entry(Some(1234), None), t0);
    let t1 = t0 + Duration::from_secs(31);
    l.tick(t1);
    for s in [5, 15, 60] {
        l.tick(t1 + Duration::from_secs(s));
    }
    assert_eq!(isolates(&rec), 1);
    assert_eq!(l.current_stage(), Some(CombatStage::Neutralize));
    let o = ev.0.lock();
    let last = o.last().unwrap();
    assert_eq!(last.stage, CombatStage::Isolate);
    assert_eq!(last.result, OutcomeResult::WouldHave, "{}", last.summary);
    assert!(
        last.summary.contains("would have isolated the host"),
        "{}",
        last.summary
    );
    assert_eq!(last.detail["applied"], false);
}

/// Lot 370 (F10-1), the ratchet's behaviour half: a COMBAT outcome is
/// `success` only when every offender's action was carried out — never
/// with an offender the gate held, whatever else the report holds.
#[test]
fn no_combat_outcome_is_a_success_with_a_held_action() {
    use super::actuator::OffenderOutcome;
    let row = |pid, containment| OffenderOutcome {
        pid,
        containment,
        kill: String::new(),
        quarantine: String::new(),
    };
    let reports = [
        vec![row(1, Containment::WouldHave)],
        vec![
            row(1, Containment::WouldHave),
            row(2, Containment::WouldHave),
        ],
        vec![
            row(1, Containment::Contained),
            row(2, Containment::WouldHave),
        ],
        vec![
            row(1, Containment::WouldHave),
            row(2, Containment::NotContained),
        ],
    ];
    for offenders in reports {
        let report = NeutralizeReport { offenders };
        for spared in [vec![], vec![(7u32, super::ProtectedReason::SshService)]] {
            let o = super::neutralize_outcome(None, &report, &spared);
            assert!(!o.success(), "{report:?} spared {spared:?}: {}", o.summary);
            assert_ne!(o.result_text(), "success");
            assert!(
                o.detail["offenders"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|r| r["would_have"] != true || r["contained"] == false),
                "{}",
                o.detail
            );
        }
        assert_ne!(report.outcome(), NeutralizeOutcome::Contained, "{report:?}");
    }
    // control: every offender contained, none spared — the only success
    let ok = NeutralizeReport {
        offenders: vec![row(1, Containment::Contained)],
    };
    assert!(super::neutralize_outcome(None, &ok, &[]).success());
}

// ── Lot M19 (the re-check of #678, NEW-1): a spared daemon's outbound
//    connects drove the exfil jump-ahead — 50 connects by a wrongly
//    attributed `apt` after the fallback gave 51 NEUTRALIZE transitions,
//    each signed with its outcome. Its connects now drive none: the episode
//    stays at INVESTIGATE, and the way back from its NEUTRALIZE is signed ──
#[test]
fn a_spared_daemon_s_connects_drive_no_neutralize() {
    for daemon in [
        ProtectedReason::Journald,
        ProtectedReason::Udevd,
        ProtectedReason::PackageManager,
    ] {
        let win = Duration::from_secs(30);
        let mut prot = HashMap::new();
        prot.insert(354, daemon);
        let (l, rec, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
        let t0 = Instant::now();
        l.engage(&entry(Some(354), Some(TriggerType::AntiTamperDenial)), t0);
        l.tick(t0 + win + Duration::from_secs(1));
        let rows = |to: &str| reasons.lock().iter().filter(|(t, _)| t == to).count();
        // the one NEUTRALIZE that found the daemon, and the signed way back
        assert_eq!(rows("NEUTRALIZE"), 1, "{daemon}: {:?}", reasons.lock());
        let back = reasons.lock().last().cloned();
        assert!(
            back.as_ref().is_some_and(|(to, r)| to == "INVESTIGATE"
                && r.contains("back to INVESTIGATE")
                && r.contains(daemon.as_str())),
            "{daemon}: the return to INVESTIGATE is signed: {back:?}"
        );
        for i in 0..50u64 {
            l.observe(
                &tcp_connect(354, [203, 0, 113, 9]),
                t0 + win + Duration::from_secs(2 + i),
            );
        }
        assert_eq!(
            rows("NEUTRALIZE"),
            1,
            "{daemon}: its connects drive no NEUTRALIZE: {:?}",
            reasons.lock()
        );
        assert_eq!(rows("INVESTIGATE"), 2, "{daemon}: {:?}", reasons.lock());
        assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
        let log = rec.log();
        assert!(
            !log.iter()
                .any(|e| e.starts_with("neutralize") || e == "isolate"),
            "{daemon}: {log:?}"
        );
        // an ordinary offender's connect still jumps ahead
        l.engage(&entry(Some(5000), None), t0 + win + Duration::from_secs(60));
        l.observe(
            &tcp_connect(5000, [203, 0, 113, 9]),
            t0 + win + Duration::from_secs(61),
        );
        assert_eq!(rows("NEUTRALIZE"), 2, "{daemon}: {:?}", reasons.lock());
        assert!(
            rec.log().iter().any(|e| e == "neutralize:[5000]"),
            "{daemon}"
        );
    }
}

// ── Lot M19 (the re-check of #678, P3): a spared daemon's child (a
//    maintainer script, a udev `RUN+=` program) is attributed and judged —
//    soft-blocked at INVESTIGATE, killed only by the tick's NEUTRALIZE —
//    with no jump-ahead on its lineage alone ──
#[test]
fn a_spared_daemon_s_child_gets_no_jump_ahead() {
    let win = Duration::from_secs(30);
    let mut prot = HashMap::new();
    prot.insert(354, ProtectedReason::PackageManager);
    let (l, rec, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
    let t0 = Instant::now();
    l.engage(&entry(Some(354), Some(TriggerType::AntiTamperDenial)), t0);
    l.tick(t0 + win + Duration::from_secs(1));
    let neutralizes = || {
        let r = reasons.lock().clone();
        (r.iter().filter(|(to, _)| to == "NEUTRALIZE").count(), r)
    };
    l.observe(&spawn(355, 354), t0 + win + Duration::from_secs(2));
    let (n, r) = neutralizes();
    assert_eq!(n, 1, "{r:?}");
    assert_eq!(l.current_stage(), Some(CombatStage::Investigate));
    assert_eq!(l.offenders(), vec![354, 355]);
    let log = rec.log();
    assert!(log.iter().any(|e| e == "soft_block:355"), "{log:?}");
    assert!(!log.iter().any(|e| e.starts_with("neutralize")), "{log:?}");
    // judged at the deadline like any offender
    l.tick(t0 + 2 * win + Duration::from_secs(3));
    let log = rec.log();
    assert!(log.iter().any(|e| e == "neutralize:[355]"), "{log:?}");
}

// ── Lot M19 (the re-check of #678, P3): the PID of a spared daemon taken
//    by another process — attributed afresh, it is no longer spared from
//    the tick (the set was keyed by PID alone) ──
#[test]
fn a_spared_daemon_s_pid_taken_by_another_process_drives_the_tick() {
    let win = Duration::from_secs(30);
    let mut prot = HashMap::new();
    prot.insert(354, ProtectedReason::PackageManager);
    let (l, _, reasons) = ladder_protected(NeutralizeOutcome::Contained, win, prot);
    let t0 = Instant::now();
    l.engage(&entry(Some(354), Some(TriggerType::AntiTamperDenial)), t0);
    l.tick(t0 + win + Duration::from_secs(1));
    let neutralizes = || {
        let r = reasons.lock().clone();
        (r.iter().filter(|(to, _)| to == "NEUTRALIZE").count(), r)
    };
    l.tick(t0 + 2 * win + Duration::from_secs(2));
    assert_eq!(neutralizes().0, 1, "{:?}", neutralizes().1);
    // the daemon exited; its PID names another process (another start)
    let t1 = t0 + 2 * win + Duration::from_secs(3);
    l.engage(
        &CombatEntry {
            cause: CombatCause::DebugForce,
            offender: Some(EntryProcess {
                pid: 354,
                start_ns: 99,
                seen_ns: 0,
            }),
        },
        t1,
    );
    l.tick(t1 + win + Duration::from_secs(1));
    let (n, r) = neutralizes();
    assert_eq!(n, 2, "{r:?}");
}
