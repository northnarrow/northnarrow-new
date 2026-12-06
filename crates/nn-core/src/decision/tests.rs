//! Integration tests for [`crate::decision::RuleEngine`] with the
//! default rule set. Each rule already has unit tests next to its
//! implementation; these cases pin the behaviour of the engine as a
//! whole — composition, ordering, and the empty-engine baseline.

use nn_model::posture_types::PostureKind;
use nn_model::{Event, ResponseAction, Severity};

use super::Rule;
use super::rules::testutil::{spawn, spawn_as};
use super::rules::{
    R001ExecFromTmp, R002ExecFromDevShm, R003ExecFromVarTmp, R008HiddenHomeBinary,
    R010BinaryInWebroot,
};
use crate::decision::host::DecisionHost;
use crate::posture::host::testing::TestHost as H;

// R08b (lab PR 251): the engine and its rule sets on the portable test host.
// The tests that need the agent's other modules (its executor, its
// weakening variables) are the agent's (`decision::host_tests`).
type RuleEngine = super::RuleEngine<H>;
type R004ExecFromProcSelfFd = super::rules::R004ExecFromProcSelfFd<H>;
type R005NetcatExec = super::rules::R005NetcatExec<H>;
type R006ReverseShellTooling = super::rules::R006ReverseShellTooling<H>;
type R007CryptoMiner = super::rules::R007CryptoMiner<H>;
type R009RootExecFromUserPath = super::rules::R009RootExecFromUserPath<H>;
type R011KernelModuleTooling = super::rules::R011KernelModuleTooling<H>;
type R012SetcapTooling = super::rules::R012SetcapTooling<H>;
type R013NamespaceEscapeTooling = super::rules::R013NamespaceEscapeTooling<H>;
type R014AtBatchScheduling = super::rules::R014AtBatchScheduling<H>;
type R015EncodingToolingServiceUid = super::rules::R015EncodingToolingServiceUid<H>;
type R016DebuggerServiceUid = super::rules::R016DebuggerServiceUid<H>;
type R017ShellFromNonstandardPath = super::rules::R017ShellFromNonstandardPath<H>;

fn default_rules() -> Vec<Box<dyn Rule>> {
    super::rules::default_rules::<H>()
}

/// Tappa 9 C8 / Tappa 9.5 K5 / Tappa 10 N6 / Tappa 10.5 D2..D5: the
/// default rule set covers 8 chain rules (NN-L-CHAIN-001..003 from
/// Tappa 10.5 + NN-L-CHAIN-004..008 cross-PID/N-event from Tappa 10.6
/// D6), 10 Tappa-2 process rules (R001..R010),
/// 7 Tappa-10.5 process rules (R011..R017), 24 FIM rules
/// (NN-L-FIM-001..014 from Tappa 9, NN-L-FIM-015..023 from
/// Tappa 10.5 D3, plus NN-L-FIM-024 anti-tamper bait from Tappa 9.5.1),
/// 4 Tappa-9.5 canary rules (NN-L-CANARY-001..004),
/// and 15 NetFlow rules (NN-L-NET-001..009 from Tappa 10,
/// NN-L-NET-010/011/013/018/019 from Tappa 10.5 D4, plus
/// NN-L-NET-014 DNS-tunnel entropy un-gated by the Tappa 4.1 DNS
/// observability refit) — 67 before T9.5.1, 68 after, 69 after BUG-034
/// R018 (module-load), 70 after NN-L-NET-020 (review 78), 71 after
/// NN-L-FIM-025 (review 86), 72 after NN-L-NET-021 (external audit
/// EBPF-013). Each family matches a distinct `Event` variant
/// set, so the first-match short-circuit is unaffected across families.
/// External audit PROC-010/PROC-009: R007 is registered twice (its
/// exact-name pass near the head, its name-fragment pass after the
/// process kills), so the engine holds 73 rules under 72 ids.
/// External audit PROC-014: the io_uring (NN-L-IOU-001/002) and BPF
/// (NN-L-BPF-001/002) rules, which only the production builder had, are
/// in `default_rules()` too: 77 rules under 76 ids. Lab PR 224: R020
/// (shell with socket stdio) and NN-L-NET-026/027 (fan-out): 80 under 79.
/// Lab PR 225 adds the ransomware rules (NN-L-IMP-001/002) and the
/// security-tool rules (NN-L-EVA-001..004): 86 rules under 85 ids. Lot
/// 275: NN-L-NET-028 ("no DNS, no connect"): 87 under 86. Lot 285:
/// NN-L-FIM-026 (kmod's configuration): 88 under 87.
#[test]
fn default_engine_has_seventy_nine_rules_across_all_families() {
    let engine = RuleEngine::with_default_rules();
    // chain 8 + tappa2 10 (+ R007's second pass) + process 7 + R020
    //   + module-load 1 (R018, BUG-034) + io_uring 2 + BPF 2 (PROC-014)
    //   + FIM 26 (NN-L-FIM-026, lot 285) + impact 2 + evasion 4 (lab PR
    //   225) + canary 4 + net 20 (NN-L-NET-028, lot 275)
    assert_eq!(
        engine.rule_count(),
        8 + 10 + 1 + 7 + 1 + 1 + 2 + 2 + 26 + 2 + 4 + 4 + 20
    );
}

#[test]
fn empty_engine_returns_none() {
    let engine = RuleEngine::new();
    assert!(engine.evaluate(&spawn("ls", "/usr/bin/ls")).is_none());
    assert!(engine.evaluate(&spawn("payload", "/tmp/payload")).is_none());
}

#[test]
fn benign_exec_does_not_fire_anything() {
    let engine = RuleEngine::with_default_rules();
    assert!(engine.evaluate(&spawn("ls", "/usr/bin/ls")).is_none());
    assert!(engine.evaluate(&spawn("bash", "/bin/bash")).is_none());
}

/// A system account's exec from /tmp is R001's kill; lot 283b: a person's
/// (uid 1000) is R001's High record below COMBAT.
#[test]
fn exec_from_tmp_routes_to_r001() {
    let engine = RuleEngine::with_default_rules();
    let v = engine
        .evaluate(&spawn_as(33, "payload", "/tmp/payload"))
        .expect("should fire");
    assert_eq!(v.rule_id, "R001_ExecFromTmp");
    assert_eq!(v.action, ResponseAction::KillProcessTree);
    assert_eq!(v.severity, Severity::Medium);
    assert_eq!(v.event_pid, 1234);
    assert_eq!(v.event_filename, "/tmp/payload");
    let v = engine
        .evaluate(&spawn("payload", "/tmp/payload"))
        .expect("should fire");
    assert_eq!(v.rule_id, "R001_ExecFromTmp");
    assert_eq!(
        (v.action, v.severity),
        (ResponseAction::Log, Severity::High)
    );
}

#[test]
fn dev_shm_exec_routes_to_r002() {
    let engine = RuleEngine::with_default_rules();
    let v = engine
        .evaluate(&spawn("dropper", "/dev/shm/dropper"))
        .expect("should fire");
    assert_eq!(v.rule_id, "R002_ExecFromDevShm");
}

#[test]
fn proc_self_fd_takes_priority_over_other_matches() {
    // R004 is registered before R009: a root /proc/self/fd exec must
    // surface as fileless-exec, not as user-path priv-esc.
    let engine = RuleEngine::with_default_rules();
    let v = engine
        .evaluate(&Event::ProcessSpawn {
            pid: 1,
            ppid: 0,
            uid: 0,
            gid: 0,
            comm: "memexec".into(),
            filename: "/proc/self/fd/3".into(),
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
        })
        .expect("should fire");
    assert_eq!(v.rule_id, "R004_ExecFromProcSelfFd");
    assert_eq!(v.severity, Severity::Critical);
    assert_eq!(v.action, ResponseAction::KillProcessTree);
}

#[test]
fn root_in_user_path_takes_priority_over_r001() {
    // A root-uid exec from /tmp/ matches both R001 (medium) and R009
    // (high). R009 is registered earlier so it wins.
    let engine = RuleEngine::with_default_rules();
    let event = spawn_as(0, "payload", "/tmp/payload");
    let v = engine
        .decide_in(&event, PostureKind::Combat)
        .expect("should fire")
        .verdict;
    assert_eq!(v.rule_id, "R009_RootExecFromUserPath");
    assert_eq!(v.severity, Severity::High);
    assert_eq!(v.action, ResponseAction::KillProcessTree);
    // Lot 278: below COMBAT R009 records it (High), and its record keeps
    // R001's kill of the same exec held too: root's exec is R009's
    for posture in [
        PostureKind::Observing,
        PostureKind::Alerted,
        PostureKind::Engaged,
    ] {
        let d = engine.decide_in(&event, posture).expect("should fire");
        assert_eq!(d.verdict.rule_id, "R009_RootExecFromUserPath", "{posture}");
        assert_eq!(d.verdict.severity, Severity::High);
        assert_eq!(d.verdict.action, ResponseAction::Log);
        assert!(d.responses.is_empty(), "{posture}: {:?}", d.responses);
    }
    // `evaluate` judges as a fresh agent does, in OBSERVING
    let v = engine.evaluate(&event).expect("should fire");
    assert_eq!(v.action, ResponseAction::Log);
}

#[test]
fn miner_match_routes_to_r007() {
    let engine = RuleEngine::with_default_rules();
    let v = engine
        .evaluate(&spawn("xmrig", "/tmp/xmrig"))
        .expect("should fire");
    assert_eq!(v.rule_id, "R007_CryptoMiner");
    assert_eq!(v.action, ResponseAction::KillProcessTree);
}

#[test]
fn rules_share_consistent_metadata() {
    // Sanity: each rule has a non-empty id, name, and category.
    let rules: Vec<Box<dyn Rule>> = vec![
        Box::new(R001ExecFromTmp::default()),
        Box::new(R002ExecFromDevShm::default()),
        Box::new(R003ExecFromVarTmp::default()),
        Box::new(R004ExecFromProcSelfFd::default()),
        Box::new(R005NetcatExec::default()),
        Box::new(R006ReverseShellTooling::new(Default::default())),
        Box::new(R007CryptoMiner::new(Default::default())),
        Box::new(R008HiddenHomeBinary),
        Box::new(R009RootExecFromUserPath::default()),
        Box::new(R010BinaryInWebroot),
    ];
    for r in &rules {
        assert!(!r.id().is_empty());
        assert!(!r.name().is_empty());
        assert!(!r.category().is_empty());
        assert!(r.id().starts_with('R'));
    }
    // Ids must be unique.
    let mut ids: Vec<&str> = rules.iter().map(|r| r.id()).collect();
    ids.sort();
    let dedup_len = {
        let mut d = ids.clone();
        d.dedup();
        d.len()
    };
    assert_eq!(ids.len(), dedup_len);
}

#[test]
fn ordering_is_deterministic() {
    // Same engine, same event → same verdict on every call.
    let engine = RuleEngine::with_default_rules();
    let evt = spawn("payload", "/tmp/payload");
    let a = engine.evaluate(&evt).unwrap().rule_id;
    let b = engine.evaluate(&evt).unwrap().rule_id;
    let c = engine.evaluate(&evt).unwrap().rule_id;
    assert_eq!(a, b);
    assert_eq!(b, c);
}

// Quick smoke: every rule's id appears with the expected string. If a
// rule id is renamed accidentally, this test fails before rule users
// (telemetry, alert dedup, future correlation) silently regress.
#[test]
fn rule_ids_are_pinned() {
    assert_eq!(R001ExecFromTmp::default().id(), "R001_ExecFromTmp");
    assert_eq!(R002ExecFromDevShm::default().id(), "R002_ExecFromDevShm");
    assert_eq!(R003ExecFromVarTmp::default().id(), "R003_ExecFromVarTmp");
    assert_eq!(
        R004ExecFromProcSelfFd::default().id(),
        "R004_ExecFromProcSelfFd"
    );
    assert_eq!(R005NetcatExec::default().id(), "R005_NetcatExec");
    assert_eq!(
        R006ReverseShellTooling::new(Default::default()).id(),
        "R006_ReverseShellTooling"
    );
    assert_eq!(
        R007CryptoMiner::new(Default::default()).id(),
        "R007_CryptoMiner"
    );
    assert_eq!(
        R007CryptoMiner::name_fragments(Default::default()).id(),
        "R007_CryptoMiner"
    );
    assert_eq!(R008HiddenHomeBinary.id(), "R008_HiddenHomeBinary");
    assert_eq!(
        R009RootExecFromUserPath::default().id(),
        "R009_RootExecFromUserPath"
    );
    assert_eq!(R010BinaryInWebroot.id(), "R010_BinaryInWebroot");
    // Tappa 10.5 D2 process rules — instantiated with an empty
    // allowlist (id() is state-independent).
    let al = std::sync::Arc::new(crate::config::comm_allowlist::CommAllowlist::<H>::default());
    assert_eq!(
        R011KernelModuleTooling::new(al.clone()).id(),
        "R011_KernelModuleTooling"
    );
    assert_eq!(
        R012SetcapTooling::new(al.clone()).id(),
        "R012_SetcapTooling"
    );
    assert_eq!(
        R013NamespaceEscapeTooling::new(al.clone()).id(),
        "R013_NamespaceEscapeTooling"
    );
    assert_eq!(
        R014AtBatchScheduling::new(al.clone()).id(),
        "R014_AtBatchScheduling"
    );
    assert_eq!(
        R015EncodingToolingServiceUid::new(al.clone()).id(),
        "R015_EncodingToolingServiceUid"
    );
    assert_eq!(
        R016DebuggerServiceUid::new(al.clone()).id(),
        "R016_DebuggerServiceUid"
    );
    assert_eq!(
        R017ShellFromNonstandardPath::new(al).id(),
        "R017_ShellFromNonstandardPath"
    );
}

/// Tappa 10.5 D6 — comprehensive ID pin across EVERY family. The
/// per-family tests (`rule_ids_are_pinned` for process,
/// `chain_rules_builder_returns_eight_rules`, the FIM/canary/net
/// builder tests) each pin their own slice; this walks the FULL
/// `default_rules()` set and asserts the exact sorted list of all 68
/// shipped IDs. Any rename, drop, duplicate, or accidental
/// addition fails here — the immutable-ID contract (decision/mod.rs)
/// covered end-to-end in one place.
///
/// Tappa 4.1 lifted the count 61 → 62 by un-gating NN-L-NET-014
/// (DNS-tunnel entropy). Tappa 10.6 D6 lifts 62 → 67 with the five new
/// cross-PID / N-event chain rules NN-L-CHAIN-004..008. Tappa 9.5.1
/// lifts 67 → 68 with NN-L-FIM-024 (anti-tamper bait); BUG-034 R018
/// (module-load) lifts 68 → 69; NN-L-NET-020 → 70; NN-L-FIM-025 → 71;
/// NN-L-NET-021 (external audit EBPF-013) → 72; the io_uring and BPF
/// rules, until then in the production builder only (external audit
/// PROC-014) → 76. [`production_engine_pins_all_rule_ids`] holds the
/// production builder to this same list, in the same order.
#[test]
fn default_engine_pins_all_seventy_nine_rule_ids() {
    let rules = default_rules();
    let mut ids: Vec<&str> = rules.iter().map(|r| r.id()).collect();
    assert_eq!(
        ids.len(),
        88,
        "engine ships 87 rules after the impact and evasion rules (lab PR 225), \
         NN-L-NET-028 (lot 275) and NN-L-FIM-026 (lot 285), R007 in two passes (external \
         audit PROC-010)"
    );
    // External audit PROC-010: R007's two passes share its id; no other
    // id appears twice.
    let r007 = ids.iter().filter(|id| **id == "R007_CryptoMiner").count();
    assert_eq!(r007, 2);
    ids.sort_unstable();
    ids.dedup();

    let unique: std::collections::BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(unique.len(), 87, "all rule IDs must be unique");

    assert_eq!(
        ids,
        vec![
            "NN-L-BPF-001_BpfProgramLoaded",
            "NN-L-BPF-002_BpfForeignHandleOrDetach",
            "NN-L-CANARY-001_FileAccess",
            "NN-L-CANARY-002_ProcessExec",
            "NN-L-CANARY-003_NetworkConnect",
            "NN-L-CANARY-004_CredentialRead",
            "NN-L-CHAIN-001_CredReadThenEgress",
            "NN-L-CHAIN-002_TmpExecThenEgress",
            "NN-L-CHAIN-003_CanaryThenEgress",
            "NN-L-CHAIN-004_CrossPidCredExfil",
            "NN-L-CHAIN-005_CrossPidTmpC2",
            "NN-L-CHAIN-006_CrossPidCanaryExfil",
            "NN-L-CHAIN-007_TmpCredExfilSequence",
            "NN-L-CHAIN-008_CrossPidPrivEscExfil",
            "NN-L-EVA-001_SecurityServiceStopped",
            "NN-L-EVA-002_SecurityToolSwitchedOff",
            "NN-L-EVA-003_SecurityToolKilled",
            "NN-L-EVA-004_SecurityToolConfigChanged",
            "NN-L-FIM-001_SystemBinaryModified",
            "NN-L-FIM-002_NewSuidBinary",
            "NN-L-FIM-003_SensitiveConfigModified",
            "NN-L-FIM-004_AuthorizedKeysModified",
            "NN-L-FIM-005_LogTruncated",
            "NN-L-FIM-006_OperatorBinaryModified",
            "NN-L-FIM-007_CronDropInCreated",
            "NN-L-FIM-008_KernelModuleModified",
            "NN-L-FIM-009_SystemdUnitDropped",
            "NN-L-FIM-010_RansomwareExtensionRename",
            "NN-L-FIM-011_AwsCredsRead",
            "NN-L-FIM-012_AzureCredsRead",
            "NN-L-FIM-013_GcpCredsRead",
            "NN-L-FIM-014_DockerCredsRead",
            "NN-L-FIM-015_BrowserCredsAccessed",
            "NN-L-FIM-016_PasswordManagerDbAccessed",
            "NN-L-FIM-017_GpgKeyringAccessed",
            "NN-L-FIM-018_LastlogTampered",
            "NN-L-FIM-019_WtmpBtmpTampered",
            "NN-L-FIM-020_ShellHistoryCleared",
            "NN-L-FIM-021_PamModuleModified",
            "NN-L-FIM-022_LdSoPreloadModified",
            "NN-L-FIM-023_SystemdTimerCreated",
            "NN-L-FIM-024_AntiTamperHoneypotModified",
            "NN-L-FIM-025_FileCapabilityGranted",
            "NN-L-FIM-026_ModprobeConfigWritten",
            "NN-L-IMP-001_RansomwareEncryption",
            "NN-L-IMP-002_RenameExtensionBurst",
            "NN-L-IOU-001_IoUringRingCreated",
            "NN-L-IOU-002_IoUringFileAndNetwork",
            "NN-L-NET-001_OutboundToBlockedIp",
            "NN-L-NET-002_OutboundToBlockedTld",
            "NN-L-NET-003_BadJa3",
            "NN-L-NET-004_SuspiciousDnsQname",
            "NN-L-NET-005_DnsTxtNullBurst",
            "NN-L-NET-006_UncommonListener",
            "NN-L-NET-007_Rfc1918FromUnusualProc",
            "NN-L-NET-008_OutboundFromTmpExec",
            "NN-L-NET-009_ByteAnomaly",
            "NN-L-NET-010_OutboundToHighRiskC2Port",
            "NN-L-NET-011_PlaintextCredService",
            "NN-L-NET-013_Beacon",
            "NN-L-NET-014_DnsTunnelEntropy",
            "NN-L-NET-018_Rfc1918LateralPort",
            "NN-L-NET-019_WildcardListener",
            "NN-L-NET-020_DnsQueryFlood",
            "NN-L-NET-021_SensorRecordFlood",
            "NN-L-NET-026_ScanFanOut",
            "NN-L-NET-027_OutboundAuthBruteforce",
            "NN-L-NET-028_ConnectWithoutDns",
            "R001_ExecFromTmp",
            "R002_ExecFromDevShm",
            "R003_ExecFromVarTmp",
            "R004_ExecFromProcSelfFd",
            "R005_NetcatExec",
            "R006_ReverseShellTooling",
            "R007_CryptoMiner",
            "R008_HiddenHomeBinary",
            "R009_RootExecFromUserPath",
            "R010_BinaryInWebroot",
            "R011_KernelModuleTooling",
            "R012_SetcapTooling",
            "R013_NamespaceEscapeTooling",
            "R014_AtBatchScheduling",
            "R015_EncodingToolingServiceUid",
            "R016_DebuggerServiceUid",
            "R017_ShellFromNonstandardPath",
            "R018_KernelModuleLoad",
            "R020_ShellWithSocketStdio",
        ]
    );
}

// ── External audit PROC-014 / PROC-015: one composition, pinned ──

/// The production engine, built as `main.rs` builds it, over empty
/// operator state (no blocklist, no allowlist entry, an inert installer
/// override) and `lineage`.
fn production_engine(lineage: crate::posture::lineage::AuthSessionTracker<H>) -> RuleEngine {
    use std::sync::Arc;

    use parking_lot::Mutex;

    use crate::config::comm_allowlist::CommAllowlist;
    use crate::net::blocklist::{Ja3Blocklist, NetBlocklist};
    RuleEngine::with_default_rules_and_net(
        Arc::new(NetBlocklist::default()),
        Arc::new(Ja3Blocklist::default()),
        Arc::new(Mutex::new(super::rules::net::DnsBurstWindow::default())),
        Arc::new(CommAllowlist::default()),
        Arc::new(CommAllowlist::default()),
        Arc::new(Mutex::new(super::rules::net::BeaconWindow::default())),
        Arc::new(crate::net::dns_cache::DnsCache::<()>::default()),
        H::inert_installer_window(),
        lineage.clone(),
        crate::canary::readers::CanaryReaders::<H>::default(),
        Arc::new(Mutex::new(super::correlation::CorrelationStore::new())),
        super::rules::net::NetRuleConfig::default(),
        Arc::new(crate::impact::RansomTracker::<H>::new(lineage.clone())),
        Arc::new(crate::impair::DefenseDetector::<H>::new(
            Arc::new(crate::impair::SecurityTools::builtin()),
            lineage,
            None,
        )),
        Default::default(),
    )
}

/// A lineage cache that reads no host `/proc`, with `execs` ingested as
/// the exec sensor would.
fn lineage_of(
    execs: &[(u32, &str)],
) -> (
    tempfile::TempDir,
    crate::posture::lineage::AuthSessionTracker<H>,
) {
    let tmp = tempfile::TempDir::new().unwrap();
    let t = crate::posture::lineage::AuthSessionTracker::<H>::new(tmp.path());
    for (pid, exe) in execs {
        t.ingest_spawn_with_argv(*pid, 1, exe, &[exe.to_string()], 1);
    }
    (tmp, t)
}

/// External audit PROC-014 (NN-AUD-429): the production builder
/// (`default_rules_with_net`, what `main.rs` runs) registers exactly the
/// rules of `default_rules()`, in the same order. The engine tests above
/// and below build `default_rules()`; with this one they hold for the
/// shipped engine too, and a family dropped from either builder (the
/// io_uring and BPF rules were in the production one only) or a rule
/// registered twice fails here.
#[test]
fn production_engine_pins_all_rule_ids() {
    let (_tmp, lineage) = lineage_of(&[]);
    let production = production_engine(lineage);
    let default = RuleEngine::with_default_rules();
    assert_eq!(production.rule_count(), 88);
    assert_eq!(production.rule_ids(), default.rule_ids());
}

/// The family of a rule id: `R` for the process rules (R001..R018), else
/// its `NN-L-<FAMILY>` prefix.
fn family(id: &str) -> &str {
    if id.starts_with('R') {
        return "R";
    }
    let rest = id.strip_prefix("NN-L-").expect("an NN-L- rule id");
    let end = "NN-L-".len() + rest.find('-').expect("NN-L-<FAMILY>-<NNN>");
    &id[..end]
}

/// External audit PROC-014: the order of the families in both builders.
/// The chains that observe precursors come first (Tappa 10.5 D5), the
/// process rules in [`super::rules`]'s `spawn_rules` order (every kill
/// before any record, PROC-009), then R018 and the families of the other
/// event kinds; NN-L-CHAIN-008, a Log, comes last so it never shadows a
/// blocking verdict.
#[test]
fn both_builders_keep_the_family_order() {
    let (_tmp, lineage) = lineage_of(&[]);
    for (name, ids) in [
        ("default_rules", RuleEngine::with_default_rules().rule_ids()),
        ("production", production_engine(lineage).rule_ids()),
    ] {
        let mut runs: Vec<(&str, usize)> = Vec::new();
        for id in &ids {
            match runs.last_mut() {
                Some((f, n)) if *f == family(id) => *n += 1,
                _ => runs.push((family(id), 1)),
            }
        }
        assert_eq!(
            runs,
            vec![
                ("NN-L-CHAIN", 7),
                ("R", 20),
                ("NN-L-IOU", 2),
                ("NN-L-BPF", 2),
                ("NN-L-FIM", 26),
                ("NN-L-IMP", 2),
                ("NN-L-EVA", 4),
                ("NN-L-CANARY", 4),
                ("NN-L-NET", 20),
                ("NN-L-CHAIN", 1),
            ],
            "{name}"
        );
        let process: Vec<&str> = ids.iter().copied().filter(|id| family(id) == "R").collect();
        assert_eq!(
            process,
            vec![
                "R004_ExecFromProcSelfFd",
                "R020_ShellWithSocketStdio",
                "R007_CryptoMiner",
                "R006_ReverseShellTooling",
                "R009_RootExecFromUserPath",
                "R010_BinaryInWebroot",
                "R011_KernelModuleTooling",
                "R012_SetcapTooling",
                "R013_NamespaceEscapeTooling",
                "R017_ShellFromNonstandardPath",
                "R002_ExecFromDevShm",
                "R001_ExecFromTmp",
                "R003_ExecFromVarTmp",
                "R005_NetcatExec",
                "R007_CryptoMiner",
                "R008_HiddenHomeBinary",
                "R014_AtBatchScheduling",
                "R015_EncodingToolingServiceUid",
                "R016_DebuggerServiceUid",
                "R018_KernelModuleLoad",
            ],
            "{name}"
        );
        assert_eq!(
            ids.last().copied(),
            Some("NN-L-CHAIN-008_CrossPidPrivEscExfil"),
            "{name}"
        );
    }
}

/// External audit PROC-014: an io_uring ring that drives file and network
/// I/O, and a BPF program load or a handle on another program's object,
/// reach their rules through both engines — no other engine test named
/// NN-L-IOU-00x or NN-L-BPF-00x.
#[test]
fn io_uring_and_bpf_events_reach_their_rules_in_both_engines() {
    use common::wire::{BPF_CMD_FOREIGN_GET_FD, IOURING_CLASS_FILE_RW, IOURING_CLASS_NET_CONNECT};
    let ring = |created: bool, classes: u32, last_opcode: u8| Event::IoUring {
        created,
        pid: 4242,
        uid: 1000,
        comm: "loader".into(),
        classes,
        count: 32,
        last_opcode,
        sq_thread: false,
        timestamp_ns: 1,
    };
    let bpf = |cmd: u32, arg: u32| Event::BpfSyscall {
        pid: 4343,
        uid: 0,
        comm: "loader".into(),
        cmd,
        arg,
        timestamp_ns: 1,
    };
    use common::bpf_cmd::BPF_PROG_LOAD;
    let (_tmp, lineage) = lineage_of(&[(4242, "/tmp/.x/loader"), (4343, "/tmp/.x/loader")]);
    for (name, engine) in [
        ("default_rules", RuleEngine::with_default_rules()),
        ("production", production_engine(lineage)),
    ] {
        let cases = [
            (
                ring(true, 0, 0),
                "NN-L-IOU-001_IoUringRingCreated",
                Severity::Low,
            ),
            (
                // file + network, completed by IORING_OP_CONNECT (16)
                ring(false, IOURING_CLASS_FILE_RW | IOURING_CLASS_NET_CONNECT, 16),
                "NN-L-IOU-002_IoUringFileAndNetwork",
                Severity::High,
            ),
            (
                bpf(BPF_PROG_LOAD, 7),
                "NN-L-BPF-001_BpfProgramLoaded",
                Severity::Medium,
            ),
            (
                bpf(BPF_CMD_FOREIGN_GET_FD, 42),
                "NN-L-BPF-002_BpfForeignHandleOrDetach",
                Severity::High,
            ),
        ];
        for (event, rule, severity) in cases {
            let v = engine
                .evaluate(&event)
                .unwrap_or_else(|| panic!("{name}: {rule} did not fire"));
            assert_eq!(v.rule_id, rule, "{name}");
            assert_eq!(v.severity, severity, "{name}: {rule}");
            assert_eq!(v.action, ResponseAction::Log, "{name}: {rule}");
        }
    }
}

/// External audit PROC-015 (NN-AUD-302): a `demo-tappa5` build enforces
/// only in detect-only or with `NN_ALLOW_DEMO_RULES=1`; any other build is
/// never held back.
#[test]
fn a_demo_build_enforces_only_with_the_operators_consent() {
    use super::engine::{ALLOW_DEMO_RULES_ENV, demo_rules_gate};
    // demo build, enforcement: refused without the variable, or with any
    // value other than 1
    for allow in [
        None,
        Some(""),
        Some("0"),
        Some("yes"),
        Some("true"),
        Some(" 1"),
    ] {
        let e = demo_rules_gate(true, false, allow).expect_err(&format!("{allow:?}"));
        assert!(
            e.contains("demo-tappa5") && e.contains(ALLOW_DEMO_RULES_ENV),
            "{e}"
        );
        assert!(e.contains("--detect-only"), "{e}");
    }
    // demo build: detect-only, or the operator's explicit 1
    assert_eq!(demo_rules_gate(true, false, Some("1")), Ok(()));
    assert_eq!(demo_rules_gate(true, true, None), Ok(()));
    assert_eq!(demo_rules_gate(true, true, Some("0")), Ok(()));
    // any other build starts whatever the variable says
    for allow in [None, Some("0"), Some("1")] {
        for detect_only in [false, true] {
            assert_eq!(demo_rules_gate(false, detect_only, allow), Ok(()));
        }
    }
}

/// External audit PROC-015 / PROC-014: the demo build is the production
/// engine with R901..R904 put first, not the demo rules over
/// `default_rules()` (no operator blocklist or allowlist).
#[cfg(feature = "demo-tappa5")]
#[test]
fn the_demo_engine_is_the_production_engine_behind_r901_to_r904() {
    let (_tmp, lineage) = lineage_of(&[]);
    let production = production_engine(lineage.clone()).rule_ids();
    let demo = production_engine(lineage).with_demo_tappa5_first();
    let ids = demo.rule_ids();
    assert_eq!(
        ids[..4],
        [
            "R901_TestBlockOutbound",
            "R902_TestNetworkIsolation",
            "R903_TestQuarantine",
            "R904_TestThrottle",
        ]
    );
    assert_eq!(ids[4..], production[..]);
    let v = demo
        .evaluate(&spawn("payload", "/tmp/payload.block-outbound"))
        .expect("R901");
    assert_eq!(v.rule_id, "R901_TestBlockOutbound");
    // no demo suffix: the production rule
    let v = demo
        .evaluate(&spawn("nn-test-payload", "/tmp/nn-test-payload"))
        .expect("R001");
    assert_eq!(v.rule_id, "R001_ExecFromTmp");
}

// ── External audit PROC-009 / PROC-010: no record stands in for a kill ──

/// A verdict's strength: its action (record < kill < kill the tree), then
/// its severity.
fn strength(v: &nn_model::Verdict) -> (u8, u8) {
    let action = match v.action {
        ResponseAction::Log => 0,
        ResponseAction::KillProcessTree => 2,
        _ => 1,
    };
    (action, v.severity as u8)
}

/// Every process rule's program names, from every kind of place, as
/// root, as a service account and as a user.
fn spawn_fixtures() -> Vec<Event> {
    let comms = [
        "insmod",
        "modprobe",
        "kmod",
        "setcap",
        "nsenter",
        "unshare",
        "runc",
        "at",
        "batch",
        "base64",
        "xxd",
        "openssl",
        "gdb",
        "strace",
        "ltrace",
        "sh",
        "bash",
        "dash",
        "socat",
        "msfvenom",
        "xmrig",
        "xmrig-cleanup",
        "nc",
        "ncat",
        "payload",
        "ls",
    ];
    let dirs = [
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/home/alice/",
        "/home/alice/.hidden/",
        "/home/alice/.cache/x/",
        "/home/alice/.cache/go-build/",
        "/home/alice/.config/autostart/",
        "/var/www/html/",
        "/usr/share/nginx/html/",
        "/usr/bin/",
        "/usr/local/bin/",
        "/opt/tools/",
    ];
    let mut out = Vec::new();
    for uid in [0, 998, 1000, 61_500, 65_534, 100_032] {
        for comm in comms {
            for dir in dirs {
                out.push(spawn_as(uid, comm, &format!("{dir}{comm}")));
            }
            out.push(spawn_as(uid, comm, "/proc/self/fd/3"));
        }
    }
    out
}

/// External audit PROC-009: for every exec, the engine's verdict is the
/// strongest any single rule returns — the strongest action, then the
/// highest severity. Before, `/tmp/insmod` was R001 (Medium), not R011
/// (High), and `/home/alice/.hidden/bash` R008's record, not R017's kill.
/// Lab PR 236 (multi-match): the decision's action is the strongest any
/// rule returns, its severity the highest any rule returns — they may come
/// from two rules — and it lists every rule that fired.
#[test]
fn the_engine_returns_the_strongest_spawn_verdict() {
    for event in spawn_fixtures() {
        // in COMBAT: no rule's kill waits for a posture (lot 278)
        let got = RuleEngine::with_default_rules().decide_in(&event, PostureKind::Combat);
        let all: Vec<nn_model::Verdict> = default_rules()
            .iter()
            .filter_map(|r| r.evaluate(&event))
            .collect();
        let strongest_action = all.iter().map(|v| strength(v).0).max();
        let highest_severity = all.iter().map(|v| v.severity as u8).max();
        let ctx = || {
            format!(
                "{event:?}\n  engine: {:?}\n  rules: {:?}",
                got.as_ref().map(|d| d.verdict.rule_id.clone()),
                all.iter()
                    .map(|v| (&v.rule_id, &v.action, v.severity))
                    .collect::<Vec<_>>()
            )
        };
        assert_eq!(
            got.as_ref().map(|d| strength(&d.verdict).0),
            strongest_action,
            "{}",
            ctx()
        );
        assert_eq!(
            got.as_ref().map(|d| d.verdict.severity as u8),
            highest_severity,
            "{}",
            ctx()
        );
        let listed: Vec<&str> = got
            .as_ref()
            .map(|d| d.matches.iter().map(|m| m.rule_id).collect())
            .unwrap_or_default();
        let fired: Vec<&str> = all.iter().map(|v| v.rule_id.as_str()).collect();
        assert_eq!(listed, fired, "{}", ctx());
    }
}

/// External audit PROC-009: a kernel-module tool run from a staging
/// directory is R011 (High, T1547.006); it was R001 (Medium).
#[test]
fn staging_kmod_tool_is_r011() {
    let engine = RuleEngine::with_default_rules();
    for path in ["/tmp/insmod", "/var/tmp/insmod"] {
        let v = engine.evaluate(&spawn("insmod", path)).expect(path);
        assert_eq!(v.rule_id, "R011_KernelModuleTooling", "{path}");
        assert_eq!(v.severity, Severity::High, "{path}");
        assert_eq!(v.action, ResponseAction::KillProcessTree, "{path}");
        assert!(v.reasoning.contains("T1547.006"), "{}", v.reasoning);
    }
    let v = engine
        .evaluate(&spawn("nsenter", "/tmp/nsenter"))
        .expect("fires");
    assert_eq!(v.rule_id, "R013_NamespaceEscapeTooling");
}

/// External audit PROC-009: the rules that only record (R014..R016, R005,
/// R008, R007's name fragments) stay behind the staging kills — the
/// audit's first proposal, every R011..R017 ahead, would have turned
/// `/tmp/at` into R014's record.
#[test]
fn a_log_rule_never_shadows_a_staging_kill() {
    let engine = RuleEngine::with_default_rules();
    for (uid, comm, path, rule) in [
        // lot 283b: R001's and R003's of a system account (a person's is
        // recorded below COMBAT)
        (998, "at", "/tmp/at", "R001_ExecFromTmp"),
        (998, "base64", "/dev/shm/base64", "R002_ExecFromDevShm"),
        (998, "gdb", "/var/tmp/gdb", "R003_ExecFromVarTmp"),
        (998, "nc", "/tmp/nc", "R001_ExecFromTmp"),
        (
            998,
            "xmrig-cleanup",
            "/tmp/xmrig-cleanup",
            "R001_ExecFromTmp",
        ),
        (
            1000,
            "bash",
            "/home/alice/.hidden/bash",
            "R017_ShellFromNonstandardPath",
        ),
    ] {
        // Lab PR 236: a record rule of higher severity may be the primary
        // rule; the staging kill is the response that runs.
        let d = engine
            .decide(&spawn_as(uid, comm, path))
            .unwrap_or_else(|| panic!("{path}"));
        assert_eq!(d.verdict.action, ResponseAction::KillProcessTree, "{path}");
        assert_eq!(d.responses.len(), 1, "{path}");
        assert_eq!(d.responses[0].rule_id, rule, "{path}");
        assert_eq!(
            d.responses[0].action,
            ResponseAction::KillProcessTree,
            "{path}"
        );
    }
}

/// External audit PROC-010: in the engine, a name that only contains a
/// miner's is recorded where nothing else kills, and the distribution's
/// socat is recorded. Lot 313 (BUG-119): the distribution's socat is placed
/// by the kernel's executed file — the exec as the LSM hook reports it.
#[test]
fn name_fragments_and_system_socat_are_recorded() {
    let engine = RuleEngine::with_default_rules();
    for (comm, path, rule) in [
        (
            "xmrig-cleanup",
            "/usr/local/bin/xmrig-cleanup",
            "R007_CryptoMiner",
        ),
        ("socat", "/usr/bin/socat", "R006_ReverseShellTooling"),
    ] {
        let v = engine
            .evaluate(&crate::decision::rules::testutil::kernel_exe(spawn(
                comm, path,
            )))
            .expect(path);
        assert_eq!(v.rule_id, rule, "{path}");
        assert_eq!(v.action, ResponseAction::Log, "{path}");
        assert_eq!(v.severity, Severity::High, "{path}");
    }
    let v = engine
        .evaluate(&spawn("xmrig", "/usr/local/bin/xmrig"))
        .expect("fires");
    assert_eq!(v.action, ResponseAction::KillProcessTree);
}

// ── Lab PR 166: an exec whose executable is the payload kills the tree ──

/// The rules whose verdict is about the executed file itself: a staging
/// directory, a user-writable path, a webroot, a copied shell, an
/// offensive tool.
const PAYLOAD_IMAGE_RULES: &[&str] = &[
    "R001_ExecFromTmp",
    "R002_ExecFromDevShm",
    "R003_ExecFromVarTmp",
    "R006_ReverseShellTooling",
    "R009_RootExecFromUserPath",
    "R010_BinaryInWebroot",
    "R017_ShellFromNonstandardPath",
];

/// Lab PR 166: none of these rules kills a single process — a dropper
/// that forked before the verdict kept its child running the payload —
/// and no rule answers an exec from a staging directory with one (the
/// tool rules R011..R013 outrank R001..R003 there). Each rule is seen
/// killing a tree at least once, so the check is not vacuous.
#[test]
fn no_payload_image_rule_kills_a_single_process() {
    let mut killed_a_tree = std::collections::BTreeSet::new();
    for event in spawn_fixtures() {
        let Event::ProcessSpawn { uid, filename, .. } = &event else {
            unreachable!("spawn fixtures are spawns");
        };
        for v in default_rules().iter().filter_map(|r| r.evaluate(&event)) {
            let payload_rule = PAYLOAD_IMAGE_RULES.contains(&v.rule_id.as_str());
            if payload_rule || super::rules::is_staging_path(filename) {
                assert_ne!(
                    v.action,
                    ResponseAction::KillProcess,
                    "{} on {filename} (uid {uid})",
                    v.rule_id
                );
            }
            if payload_rule && v.action == ResponseAction::KillProcessTree {
                killed_a_tree.insert(v.rule_id);
            }
        }
    }
    let expected: std::collections::BTreeSet<String> =
        PAYLOAD_IMAGE_RULES.iter().map(|r| r.to_string()).collect();
    assert_eq!(killed_a_tree, expected);
}

/// External audit PROC-012: in the engine, an encoder or a debugger run by
/// `nobody` or by a `DynamicUser=yes` unit is recorded by R015 or R016; a
/// human user's, and a rootless container's sub-uid's, are not.
#[test]
fn nobody_and_dynamic_user_tools_are_recorded() {
    let engine = RuleEngine::with_default_rules();
    for (uid, comm, rule) in [
        (65_534, "base64", "R015_EncodingToolingServiceUid"),
        (61_500, "openssl", "R015_EncodingToolingServiceUid"),
        (65_534, "gdb", "R016_DebuggerServiceUid"),
        (61_500, "strace", "R016_DebuggerServiceUid"),
    ] {
        let path = format!("/usr/bin/{comm}");
        let v = engine
            .evaluate(&spawn_as(uid, comm, &path))
            .unwrap_or_else(|| panic!("{uid} {comm}"));
        assert_eq!(v.rule_id, rule, "{uid} {comm}");
        assert_eq!(v.action, ResponseAction::Log, "{uid} {comm}");
        assert_eq!(v.severity, Severity::Medium, "{uid} {comm}");
    }
    for uid in [0, 1000, 100_032] {
        for comm in ["base64", "gdb"] {
            let path = format!("/usr/bin/{comm}");
            assert!(
                engine.evaluate(&spawn_as(uid, comm, &path)).is_none(),
                "{uid} {comm}"
            );
        }
    }
}

/// External audit PROC-013: in the engine, a binary in `~/.cache/<dir>/`
/// or `~/.config/<dir>/` is R008's record, the named tool directories stay
/// exempt, and a shell there is still R017's kill.
#[test]
fn a_binary_under_cache_or_config_is_r008() {
    let engine = RuleEngine::with_default_rules();
    for path in [
        "/home/alice/.cache/x/payload",
        "/home/alice/.config/x/payload",
        "/home/alice/.config/systemd/user/payload",
        "/home/alice/.config/autostart/payload",
    ] {
        let v = engine.evaluate(&spawn("payload", path)).expect(path);
        assert_eq!(v.rule_id, "R008_HiddenHomeBinary", "{path}");
        assert_eq!(v.action, ResponseAction::Log, "{path}");
        assert_eq!(v.severity, Severity::Medium, "{path}");
    }
    for path in [
        "/home/alice/.cache/go-build/3f/3f9a-d/hello",
        "/home/alice/.cache/ms-playwright/chromium-1140/chrome-linux/chrome",
        "/home/alice/.config/Code/User/globalStorage/ext/install/bin/clangd",
    ] {
        assert!(engine.evaluate(&spawn("x", path)).is_none(), "{path}");
    }
    let v = engine
        .evaluate(&spawn("bash", "/home/alice/.cache/x/bash"))
        .expect("fires");
    assert_eq!(v.rule_id, "R017_ShellFromNonstandardPath");
    assert_eq!(v.action, ResponseAction::KillProcessTree);
}

/// External audit NETR-016: in the engine, one lookup of a long name with
/// a high-entropy first label (A, AAAA, a retry) is ONE record, -014's;
/// -004 no longer records the leg -014 dropped as a repeat. A name sent
/// again after the dedup window is answered again.
#[test]
fn one_lookup_of_a_tunnel_shaped_name_is_one_record() {
    let engine = RuleEngine::with_default_rules();
    let q = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6.exfil.example.com";
    let leg = |qtype: u16, ts_ns: u64| Event::DnsQuery {
        pid: 4321,
        uid: 1000,
        comm: "getent".into(),
        exe: Some("/usr/bin/getent".into()),
        query_name: q.into(),
        query_type: qtype,
        dns_server: [0; 16],
        family: 2,
        timestamp_ns: ts_ns,
        qname_partial: false,
        known_resolver: false,
    };
    let t = 1_000_000_000u64;
    let got: Vec<String> = [(1u16, t), (28, t + 5_000_000), (1, t + 130_000_000)]
        .into_iter()
        .filter_map(|(qt, ts)| engine.evaluate(&leg(qt, ts)))
        .map(|v| {
            assert_eq!(v.action, ResponseAction::Log);
            assert_eq!(v.event_pid, 4321);
            v.rule_id
        })
        .collect();
    assert_eq!(got, ["NN-L-NET-014_DnsTunnelEntropy"]);
    let again = engine
        .evaluate(&leg(1, t + 3_000_000_000))
        .expect("a lookup after the window");
    assert_eq!(again.rule_id, "NN-L-NET-014_DnsTunnelEntropy");
}

/// External audit NETR-015: in the boot-time engine (no lineage) a
/// listener record that names its image is judged on it: a staging image
/// on 8080 is recorded, a system daemon's is not.
#[test]
fn a_staging_listener_on_8080_is_recorded() {
    let engine = RuleEngine::with_default_rules();
    let listen = |exe: &str, comm: &str| {
        Event::NetListener(nn_model::telemetry::NetListenerEvent {
            timestamp_ns: 100,
            family: 2,
            bind_addr: std::net::Ipv4Addr::UNSPECIFIED.into(),
            bind_port: 8080,
            proto: 6,
            pid: 4400,
            uid: 1000,
            comm: comm.into(),
            exe: Some(exe.into()),
        })
    };
    let v = engine
        .evaluate(&listen("/tmp/backdoor", "backdoor"))
        .expect("recorded");
    assert_eq!(v.rule_id, "NN-L-NET-019_WildcardListener");
    assert_eq!(v.action, ResponseAction::Log);
    assert_eq!(v.severity, Severity::Medium);
    assert!(
        engine
            .evaluate(&listen("/usr/sbin/lighttpd", "lighttpd"))
            .is_none()
    );
}

/// Lab PR 221: the engine hands back the ATT&CK references of the rule
/// that fired, for its detection record — R001's, for an exec from /tmp —
/// and nothing when no rule fires.
#[test]
fn the_engine_returns_the_attack_references_of_the_rule_that_fired() {
    let engine = RuleEngine::with_default_rules();
    let (v, refs) = engine
        .evaluate_with_attack(&spawn("payload", "/tmp/payload"))
        .expect("R001 fires");
    assert_eq!(v.rule_id, "R001_ExecFromTmp");
    assert_eq!(refs, R001ExecFromTmp::default().attack());
    assert!(!refs.is_empty());
    assert!(
        engine
            .evaluate_with_attack(&spawn("ls", "/usr/bin/ls"))
            .is_none()
    );
}
// ── Lab PR 224 (CM-02): a flow judged in its phases ─────────────────────

/// A TCP row of `pid` to `dst:port` in `phase`, connected at `start_ns`.
fn tcp_row(
    pid: u32,
    exe: &str,
    dst: &str,
    port: u16,
    start_ns: u64,
    phase: nn_model::telemetry::FlowPhase,
) -> Event {
    use nn_model::telemetry::FlowPhase;
    let open = phase != FlowPhase::Closed;
    Event::NetFlow(nn_model::telemetry::NetFlowEvent {
        start_ns,
        end_ns: if open { 0 } else { start_ns + 5_000_000_000 },
        family: 2,
        src_addr: "0.0.0.0".parse().unwrap(),
        src_port: 0,
        dst_addr: dst.parse().unwrap(),
        dst_port: port,
        proto: 6,
        pid,
        uid: 1000,
        comm: exe.rsplit('/').next().unwrap().into(),
        exe: Some(exe.into()),
        proc_start_ns: 0,
        bytes_sent: if open { 0 } else { 200 * 1024 * 1024 },
        bytes_recv: 0,
        resolved_hostname: None,
        tls_fingerprint: None,
        flow_id: String::new(),
        close_reason: 0,
        phase,
        observed_ns: match phase {
            FlowPhase::Snapshot => start_ns + 90_000_000_000,
            FlowPhase::Closed => 0,
            _ => start_ns,
        },
        dns_resolution: Default::default(),
    })
}

/// MS-04: a connection to a C2 port is judged at its connect — the
/// starting tree had no row for an open flow — and NN-L-NET-010 does not
/// answer it a second time at the close, where NN-L-NET-009 (its volume,
/// known only then) still does.
#[test]
fn a_c2_port_flow_is_judged_at_the_connect_once() {
    use nn_model::telemetry::FlowPhase;
    let (_tmp, lineage) = lineage_of(&[]);
    let engine = production_engine(lineage);
    let before = super::engine::connect_verdicts_total();
    let at = 7_000_000_000;
    let v = engine
        .evaluate(&tcp_row(
            4100,
            "/usr/bin/python3.12",
            "127.0.0.1",
            4444,
            at,
            FlowPhase::Connect,
        ))
        .expect("judged at the connect");
    assert_eq!(v.rule_id, "NN-L-NET-010_OutboundToHighRiskC2Port");
    assert_eq!(v.action, ResponseAction::KillProcess);
    assert!(
        v.reasoning.contains("judged at the connect"),
        "{}",
        v.reasoning
    );
    assert!(super::engine::connect_verdicts_total() > before);
    assert_eq!(engine.open_flows_with_verdicts(), 1);
    let at_close = engine
        .evaluate(&tcp_row(
            4100,
            "/usr/bin/python3.12",
            "127.0.0.1",
            4444,
            at,
            FlowPhase::Closed,
        ))
        .expect("the volume is judged at the close");
    assert_eq!(at_close.rule_id, "NN-L-NET-009_ByteAnomaly");
    assert_eq!(
        engine.open_flows_with_verdicts(),
        0,
        "forgotten at the close"
    );
    // Another flow of the same process is a new flow.
    let again = engine
        .evaluate(&tcp_row(
            4100,
            "/usr/bin/python3.12",
            "127.0.0.1",
            4444,
            at + 1,
            FlowPhase::Connect,
        ))
        .expect("a new flow");
    assert_eq!(again.rule_id, "NN-L-NET-010_OutboundToHighRiskC2Port");
}

/// The record-only rules judge the closed row alone: an open flow to an
/// internal host is recorded once, at the close.
#[test]
fn record_rules_wait_for_the_close() {
    use nn_model::telemetry::FlowPhase;
    let engine = RuleEngine::with_default_rules();
    let row = |phase| tcp_row(4200, "/opt/app/bin/client", "10.0.0.5", 8080, 1, phase);
    assert!(engine.evaluate(&row(FlowPhase::Connect)).is_none());
    assert!(engine.evaluate(&row(FlowPhase::Snapshot)).is_none());
    let v = engine
        .evaluate(&row(FlowPhase::Closed))
        .expect("recorded at close");
    assert_eq!(v.action, ResponseAction::Log);
}

/// CM-02 b: a credential read made after the connect of a session that
/// stays open completes CHAIN-001 at the next snapshot, once — the close
/// gives no second chain verdict. The starting tree judged it only when
/// the session closed.
#[test]
fn a_snapshot_completes_a_chain_while_the_session_is_open() {
    use nn_model::telemetry::{FimEvent, FimOp, FlowPhase};
    let engine = RuleEngine::with_default_rules();
    let start = 100_000_000_000;
    let row = |phase| {
        tcp_row(
            4300,
            "/usr/bin/python3.12",
            "203.0.113.20",
            443,
            start,
            phase,
        )
    };
    assert!(engine.evaluate(&row(FlowPhase::Connect)).is_none());
    let read = Event::Fim(FimEvent {
        timestamp_ns: start + 30_000_000_000,
        path: "/root/.password-store/bank.gpg".into(),
        op: FimOp::Opened,
        new_sha256: None,
        baseline_sha256: None,
        new_size: None,
        baseline_size: None,
        modifier_exe: None,
        modifier_pid: 4300,
        modifier_uid: 0,
        modifier_comm: "python3".into(),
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
    });
    // The read's own record (the FIM rule) — a late chain completion on
    // the open flow's connect would also do; either way one chain verdict.
    let first = engine.evaluate(&read);
    let snap = engine.evaluate(&row(FlowPhase::Snapshot));
    let chains: Vec<String> = [first, snap]
        .into_iter()
        .flatten()
        .map(|v| v.rule_id)
        .filter(|id| id.starts_with("NN-L-CHAIN-"))
        .collect();
    assert_eq!(chains, ["NN-L-CHAIN-001_CredReadThenEgress"], "{chains:?}");
    let close = engine.evaluate(&row(FlowPhase::Closed));
    assert!(
        close
            .as_ref()
            .is_none_or(|v| !v.rule_id.starts_with("NN-L-CHAIN-")),
        "{close:?}"
    );
}

/// CM-02 c: a connect the kernel refused is NN-L-NET-001's alone, and its
/// reasoning says no connection was made; a port rule does not judge it.
#[test]
fn a_refused_connect_is_net_001s_record() {
    use nn_model::telemetry::FlowPhase;
    use std::sync::Arc;
    let mut engine = RuleEngine::new();
    let bl = crate::net::blocklist::NetBlocklist::from_entries([
        crate::net::blocklist::NetBlocklistEntry::parse("192.0.2.0/24").unwrap(),
    ]);
    for r in super::rules::net::net_rules(
        Arc::new(bl),
        Arc::new(crate::net::blocklist::Ja3Blocklist::empty()),
        Arc::new(parking_lot::Mutex::new(
            super::rules::net::DnsBurstWindow::new(),
        )),
        Arc::new(crate::config::comm_allowlist::CommAllowlist::<H>::default()),
        Arc::new(parking_lot::Mutex::new(
            super::rules::net::BeaconWindow::new(),
        )),
        Arc::new(crate::net::dns_cache::DnsCache::<()>::default()),
        None,
        super::rules::net::NetRuleConfig::default(),
        None,
    ) {
        engine.add_rule(r);
    }
    let v = engine
        .evaluate(&tcp_row(
            4400,
            "/tmp/x",
            "192.0.2.7",
            4444,
            9,
            FlowPhase::Denied,
        ))
        .expect("recorded");
    assert_eq!(v.rule_id, "NN-L-NET-001_OutboundToBlockedIp");
    assert!(
        v.reasoning.contains("no connection was made"),
        "{}",
        v.reasoning
    );
    assert!(
        engine
            .evaluate(&tcp_row(
                4401,
                "/tmp/x",
                "198.51.100.7",
                4444,
                9,
                FlowPhase::Denied
            ))
            .is_none()
    );
}

/// Lab PR 224: the cost of judging a flow at its connect, in the production
/// engine (chains, process, FIM, canary and network rules), against the
/// closed row's. A unit benchmark: it prints the cost per row and fails
/// only past a bound no build should reach (a lock or a scan per flow
/// would). `cargo test -p northnarrow-agent --lib connect_time_evaluation_cost -- --nocapture`.
#[test]
fn connect_time_evaluation_cost() {
    use nn_model::telemetry::FlowPhase;
    let (_tmp, lineage) = lineage_of(&[]);
    let engine = production_engine(lineage);
    const N: u32 = 20_000;
    let rows = |phase: FlowPhase| -> Vec<Event> {
        (0..N)
            .map(|i| {
                let dst = format!("198.18.{}.{}", (i >> 8) & 0xff, i & 0xff);
                tcp_row(
                    50_000 + (i % 5_000),
                    "/usr/bin/python3.12",
                    &dst,
                    443,
                    u64::from(i) * 1_000_000,
                    phase,
                )
            })
            .collect()
    };
    let connects = rows(FlowPhase::Connect);
    let closes = rows(FlowPhase::Closed);
    let t = std::time::Instant::now();
    for e in &connects {
        std::hint::black_box(engine.evaluate(e));
    }
    let connect_ns = t.elapsed().as_nanos() / u128::from(N);
    let t = std::time::Instant::now();
    for e in &closes {
        std::hint::black_box(engine.evaluate(e));
    }
    let close_ns = t.elapsed().as_nanos() / u128::from(N);
    eprintln!(
        "connect-time evaluation: {connect_ns} ns/row, closed-row evaluation: {close_ns} ns/row \
         ({N} rows, {} build)",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    assert!(
        connect_ns < 500_000,
        "connect-time evaluation {connect_ns} ns/row: something scans or blocks per flow"
    );
}

// ── Lab PR 236: multi-match — the shadowing bugs, the policy, detect-only ──

/// The production engine (`replay::engine`: the shipped lists, an empty
/// `/proc`) under `policy`.
struct Prod {
    _proc: tempfile::TempDir,
    lineage: crate::posture::lineage::AuthSessionTracker<H>,
    engine: RuleEngine,
}

fn prod(policy: &str) -> Prod {
    let proc = tempfile::TempDir::new().unwrap();
    let lineage = crate::posture::lineage::AuthSessionTracker::<H>::new(proc.path());
    let engine = super::replay::engine(super::replay::HostParts {
        configs: std::path::Path::new(concat!(env!("NN_REPO_ROOT"), "/configs")),
        proc_root: proc.path(),
        lineage: lineage.clone(),
        ransom: std::sync::Arc::new(crate::impact::RansomTracker::<H>::new(lineage.clone())),
        resolvers: Vec::new(),
        policy: super::rule_policy::parse(policy).unwrap(),
    });
    Prod {
        _proc: proc,
        lineage,
        engine,
    }
}

impl Prod {
    fn decide(&self, e: &Event) -> Option<super::combine::Decision> {
        self.decide_in(e, PostureKind::Observing)
    }

    /// Lot 278: judged in `posture`, as the agent judges.
    fn decide_in(&self, e: &Event, posture: PostureKind) -> Option<super::combine::Decision> {
        if let Event::ProcessSpawn {
            pid,
            ppid,
            uid,
            filename,
            argv,
            timestamp_ns,
            exe,
            start_ns,
            ..
        } = e
        {
            self.lineage.ingest_exec(
                *pid,
                *ppid,
                exe.path_or(filename),
                argv,
                *timestamp_ns,
                *start_ns,
                *uid,
            );
        }
        self.engine.decide_in(e, posture)
    }
}

fn ids(d: &super::combine::Decision) -> Vec<&'static str> {
    d.matches.iter().map(|m| m.rule_id).collect()
}

fn fim_event(path: &str, op: nn_model::telemetry::FimOp, pid: u32, uid: u32, ts: u64) -> Event {
    Event::Fim(nn_model::telemetry::FimEvent {
        timestamp_ns: ts,
        path: path.to_string(),
        op,
        new_sha256: None,
        baseline_sha256: None,
        new_size: None,
        baseline_size: None,
        modifier_exe: Some("/home/u/.local/bin/implant".to_string()),
        modifier_pid: pid,
        modifier_uid: uid,
        modifier_comm: "implant".to_string(),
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

fn net_flow(pid: u32, dst: [u8; 4], port: u16, proto: u8, ts: u64, sent: u64) -> Event {
    Event::NetFlow(nn_model::telemetry::NetFlowEvent {
        start_ns: ts,
        end_ns: ts + 1_000,
        family: 2,
        src_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 2, 15)),
        src_port: 40_100,
        dst_addr: std::net::IpAddr::V4(dst.into()),
        dst_port: port,
        proto,
        pid,
        uid: 1000,
        comm: "exfil".to_string(),
        exe: Some("/home/u/.local/bin/exfil".to_string()),
        proc_start_ns: 0,
        bytes_sent: sent,
        bytes_recv: 128,
        resolved_hostname: None,
        tls_fingerprint: None,
        flow_id: format!("t-{pid}-{ts}"),
        close_reason: 0,
        phase: Default::default(),
        observed_ns: 0,
        dns_resolution: Default::default(),
    })
}

const SEC: u64 = 1_000_000_000;

/// FIM-023 was never reached: FIM-009 matched the same `.timer` first.
#[test]
fn shadow_fim023_fires_with_fim009_on_a_timer() {
    let p = prod("");
    let d = p
        .decide(&fim_event(
            "/etc/systemd/system/x.timer",
            nn_model::telemetry::FimOp::Created,
            7001,
            0,
            10 * SEC,
        ))
        .expect("a decision");
    assert_eq!(
        ids(&d),
        [
            "NN-L-FIM-009_SystemdUnitDropped",
            "NN-L-FIM-023_SystemdTimerCreated"
        ]
    );
    // Lot 283b: NN-L-FIM-009's kill of the writer is held (a record); the
    // timer's own rule kills it, and is the primary.
    assert_eq!(d.verdict.rule_id, "NN-L-FIM-023_SystemdTimerCreated");
    assert!(
        d.attack()
            .iter()
            .any(|a| a.technique.as_str() == "T1053.006")
    );
    assert_eq!(d.responses.len(), 1, "one kill of the writer");
    assert_eq!(d.responses[0].rule_id, "NN-L-FIM-023_SystemdTimerCreated");
}

/// FIM-002 (a Log) used to win over FIM-004 (a kill) on a new
/// authorized_keys under /home. Both are now recorded, FIM-004 primary
/// (High); its kill stays held by the legacy ceiling (an administrator's
/// ssh-copy-id is not killed) until `enforce NN-L-FIM-004` lifts it.
#[test]
fn shadow_fim004_is_recorded_and_its_kill_waits_for_enforce() {
    let keys = || {
        fim_event(
            "/home/u/.ssh/authorized_keys",
            nn_model::telemetry::FimOp::Created,
            7002,
            1000,
            10 * SEC,
        )
    };
    let d = prod("").decide(&keys()).expect("a decision");
    assert_eq!(
        ids(&d),
        [
            "NN-L-FIM-002_NewSuidBinary",
            "NN-L-FIM-004_AuthorizedKeysModified"
        ]
    );
    assert_eq!(d.verdict.rule_id, "NN-L-FIM-004_AuthorizedKeysModified");
    assert_eq!(d.verdict.severity, Severity::High);
    assert_eq!(d.verdict.action, ResponseAction::Log, "the legacy ceiling");
    assert!(d.responses.is_empty());
    let k = d.primary();
    assert_eq!(k.held, Some(super::combine::LEGACY_CEILING));
    assert_eq!(k.held_action, Some(ResponseAction::KillProcess));
    assert!(
        d.verdict
            .reasoning
            .contains("`enforce NN-L-FIM-004` in the signed per-rule policy lifts it")
    );
    let d = prod("enforce NN-L-FIM-004\n")
        .decide(&keys())
        .expect("a decision");
    assert_eq!(d.verdict.action, ResponseAction::KillProcess);
    assert_eq!(
        d.responses[0].rule_id,
        "NN-L-FIM-004_AuthorizedKeysModified"
    );
    assert_eq!(d.primary().held, None);
}

/// The legacy ceiling never lowers what the first-match engine ran: on a
/// `/tmp` exec by root, R009 (the first match) kills the tree as before,
/// R001's tree kill of the same process runs within it.
#[test]
fn the_ceiling_keeps_the_legacy_winners_kill() {
    let d = prod("")
        .decide_in(&spawn_as(0, "payload", "/tmp/payload"), PostureKind::Combat)
        .expect("a decision");
    assert_eq!(d.verdict.action, ResponseAction::KillProcessTree);
    assert_eq!(d.responses.len(), 1);
    assert!(d.matches.iter().all(|m| m.held.is_none()), "{:?}", ids(&d));
}

/// Lot 278: below COMBAT, R009's kill of a root exec from a user-writable
/// path is held by the posture: R009's record (High) names the hold, and
/// the staging rule's kill of root's exec is held the same way by its own
/// floor (root's exec from /tmp is R009's to decide). A posture hold lets a
/// later rule's response through, as a switch's does (review of #493, A1:
/// below). A signed `enforce` gives R009 its kill back in every posture;
/// `enforce` of R001 alone kills too (the operator's choice).
#[test]
fn below_combat_r009_records_and_its_record_holds_the_staging_kill() {
    let exec = spawn_as(0, "payload", "/tmp/payload");
    let d = prod("")
        .decide_in(&exec, PostureKind::Engaged)
        .expect("a decision");
    assert_eq!(d.verdict.rule_id, "R009_RootExecFromUserPath");
    assert_eq!(d.verdict.action, ResponseAction::Log);
    assert_eq!(d.verdict.severity, Severity::High);
    assert!(d.responses.is_empty(), "{:?}", d.responses);
    let r009 = d.primary();
    assert_eq!(r009.held, Some(super::posture_floor::KILL_FLOORS[0].held));
    assert_eq!(r009.held_action, Some(ResponseAction::KillProcessTree));
    let r001 = d
        .matches
        .iter()
        .find(|m| m.rule_id == "R001_ExecFromTmp")
        .expect("R001 matched");
    assert_eq!(r001.held, Some(super::posture_floor::KILL_FLOORS[1].held));
    assert_eq!(r001.verdict.action, ResponseAction::Log);
    for posture in [PostureKind::Observing, PostureKind::Engaged] {
        let d = prod("enforce R009_RootExecFromUserPath\n")
            .decide_in(&exec, posture)
            .expect("a decision");
        assert_eq!(
            d.verdict.action,
            ResponseAction::KillProcessTree,
            "{posture}"
        );
        assert_eq!(d.responses.len(), 1);
        assert!(
            d.verdict
                .reasoning
                .contains("enforced by the signed per-rule policy")
        );
    }
    let d = prod("enforce R001_ExecFromTmp\n")
        .decide_in(&exec, PostureKind::Observing)
        .expect("a decision");
    assert_eq!(d.responses.len(), 1);
    assert_eq!(d.responses[0].rule_id, "R001_ExecFromTmp");
}

/// Lot 369: the go helpers of the tests below — an exec as `uid` of `path`
/// with `argv` at `ts`, its image a root-only tree's (`rooted`) or the
/// kernel's canonical path of a file elsewhere.
fn go_exec(
    pid: u32,
    ppid: u32,
    uid: u32,
    path: &str,
    argv: &[&str],
    ts: u64,
    rooted: bool,
) -> Event {
    use common::wire::exe::exe_flags;
    let mut e = spawn_as(uid, "x", path);
    if let Event::ProcessSpawn {
        pid: pp,
        ppid: parent,
        timestamp_ns,
        exe,
        argv: a,
        ..
    } = &mut e
    {
        (*pp, *parent, *timestamp_ns) = (pid, ppid, ts);
        *a = argv.iter().map(|s| s.to_string()).collect();
        exe.path = path.into();
        exe.flags |= exe_flags::KNOWN;
        if rooted {
            (exe.dev, exe.ino) = (2049, u64::from(pid));
            exe.flags |= exe_flags::ROOT_DIR;
        }
    }
    e
}

/// Lot 369: the packaged toolchain's linker, as `go` runs it.
const GO_LINK: &str = "/usr/lib/go-1.22/pkg/tool/linux_amd64/link";

/// Lot 369: `go` (`go_pid`, uid `uid`) runs its linker (`link_pid`) to
/// write `out`, at `ts`.
fn go_link(p: &Prod, link_pid: u32, go_pid: u32, uid: u32, out: &str, ts: u64) {
    p.lineage.ingest_spawn_event(&go_exec(
        link_pid,
        go_pid,
        uid,
        GO_LINK,
        &[
            GO_LINK,
            "-o",
            out,
            "-importcfg",
            "/x/importcfg.link",
            "-buildmode=exe",
            "/x/_pkg_.a",
        ],
        ts,
        true,
    ));
}

/// Lot 369 (the soak of rc5: R001 High at every `go test` and `go run` on
/// the three guests): what the packaged `go` itself built and then runs —
/// `go test`'s test binary, `go run`'s program, in the layout of its work
/// directory in `/tmp` or `/var/tmp`, written by the packaged toolchain's
/// own linker that this very `go` ran (the review of #576, F1), run by that
/// `go` for a person's account — is R001's or R003's Low record, never a
/// kill, in every posture (lot 346 left it out of the posture's exec arm
/// only; decision 283b recorded it High). The attack shapes stay judged:
/// the same file run by a shell, by the test binary itself, by a `go` in a
/// home, a file outside the work directory's layout, the test binary
/// unlinked when the kernel ran it — High below COMBAT (the kill held), as
/// before. Fails on main (High).
#[test]
fn go_test_and_go_run_built_by_the_packaged_go_are_recorded_low() {
    let p = prod("");
    p.lineage
        .ingest_spawn_event(&go_exec(300, 1, 1000, "/usr/bin/bash", &["bash"], 1, true));
    p.lineage.ingest_spawn_event(&go_exec(
        8000,
        300,
        1000,
        "/usr/lib/go-1.22/bin/go",
        &["go", "test", "./..."],
        2,
        true,
    ));
    p.lineage.ingest_spawn_event(&go_exec(
        8010,
        300,
        1000,
        "/home/u/sdk/go1.23.0/bin/go",
        &["go", "test"],
        2,
        true,
    ));
    let built = [
        "/tmp/go-build2618259110/b053/calc.test",
        "/tmp/go-build4098838642/b001/exe/nncorpus",
        "/var/tmp/go-build77/b012/x.test",
    ];
    for (i, out) in (0u32..).zip(built) {
        go_link(&p, 8100 + i, 8000, 1000, out, 3);
        go_link(&p, 8200 + i, 8010, 1000, out, 3);
    }
    let mut pid = 9000;
    let mut judged = |ppid: u32, image: &str, posture: PostureKind, deleted: bool| {
        pid += 1;
        let mut e = go_exec(pid, ppid, 1000, image, &[image], 5, false);
        if deleted {
            if let Event::ProcessSpawn { exe, .. } = &mut e {
                exe.flags |= common::wire::exe::exe_flags::DELETED;
            }
        }
        let d = p.decide_in(&e, posture).expect("a decision");
        (d.verdict.severity, d.verdict.action, d.responses.len())
    };
    for posture in [
        PostureKind::Observing,
        PostureKind::Alerted,
        PostureKind::Engaged,
        PostureKind::Combat,
    ] {
        for image in built {
            assert_eq!(
                judged(8000, image, posture, false),
                (Severity::Low, ResponseAction::Log, 0),
                "{posture} {image}"
            );
        }
    }
    // the attack shapes: High (the kill held below COMBAT), as before
    let built = built[0];
    for (ppid, image, deleted) in [
        (300, built, false),
        (9001, built, false),
        (8010, built, false),
        (8000, "/tmp/go-build1/evil/calc.test", false),
        (8000, "/tmp/evil", false),
        (8000, built, true),
    ] {
        let (sev, action, _) = judged(ppid, image, PostureKind::Engaged, deleted);
        assert!(
            matches!(sev, Severity::High | Severity::Critical),
            "{ppid} {image} {deleted}: {sev:?} {action:?}"
        );
    }
}

/// The review of #576 (F1, its probe): what the packaged `go` only
/// launches from a `go-build`-shaped directory — a `-vettool` (`go vet
/// -vettool=/tmp/go-build1/b1/x`), an `-exec` wrapper, a `go generate`
/// command, a file another process dropped there — was R001's Low record
/// on the head of #576 (the layout and the forker, not who wrote the file),
/// in every posture: a web shell's payload as `www-data`, not killed in
/// COMBAT (main: R001 Medium + KillProcessTree). It is judged as on main:
/// the service account's killed in every posture, the person's High (the
/// kill held below COMBAT) — as is a file the packaged linker was run to
/// write by another process than the `go` that runs it (a shell running
/// `link`, a second `go`, a `-toolexec` program in between), an argv of two
/// outputs, a linker of a toolchain in a home or of another `GOROOT` than
/// the `go`'s, a linker without its image, and a link noted after the
/// exec. Fails on the head of #576 (Low).
#[test]
fn a_program_go_only_launches_from_a_go_build_dir_stays_judged() {
    let p = prod("");
    let go = "/usr/lib/go-1.22/bin/go";
    // a web shell (www-data) runs the packaged go with a dropped vettool
    p.lineage
        .ingest_spawn_event(&go_exec(400, 1, 33, "/usr/bin/dash", &["sh"], 1, true));
    let vettool = "/tmp/go-build1/b1/x";
    p.lineage.ingest_spawn_event(&go_exec(
        8100,
        400,
        33,
        go,
        &["go", "vet", "-vettool=/tmp/go-build1/b1/x", "."],
        2,
        true,
    ));
    for posture in [
        PostureKind::Observing,
        PostureKind::Engaged,
        PostureKind::Combat,
    ] {
        let e = go_exec(9100, 8100, 33, vettool, &[vettool, "-V=full"], 5, false);
        let d = p.decide_in(&e, posture).expect("a decision");
        assert_eq!(d.verdict.rule_id, "R001_ExecFromTmp", "{posture}");
        assert_eq!(
            (
                d.verdict.severity,
                d.verdict.action.clone(),
                d.responses.len()
            ),
            (Severity::Medium, ResponseAction::KillProcessTree, 1),
            "{posture}: the service account's dropped vettool"
        );
    }
    // a person's go: the same shapes are its High record, the kill held
    p.lineage
        .ingest_spawn_event(&go_exec(300, 1, 1000, "/usr/bin/bash", &["bash"], 1, true));
    p.lineage.ingest_spawn_event(&go_exec(
        8000,
        300,
        1000,
        go,
        &["go", "test", "-exec=/tmp/go-build7/b7/wrap", "."],
        2,
        true,
    ));
    p.lineage.ingest_spawn_event(&go_exec(
        8020,
        300,
        1000,
        go,
        &["go", "tool", "link"],
        2,
        true,
    ));
    let toolexec = "/home/u/bin/wrap";
    p.lineage
        .ingest_spawn_event(&go_exec(8030, 8000, 1000, toolexec, &[toolexec], 3, false));
    // a shell runs the packaged linker; a second go links; a -toolexec
    // program runs the linker; two outputs; a toolchain's linker in a home
    let shell_out = "/tmp/go-build3/b001/exe/a";
    let other_out = "/tmp/go-build4/b001/exe/a";
    let toolexec_out = "/tmp/go-build5/b001/exe/a";
    let twice_out = "/tmp/go-build6/b001/exe/a";
    let home_out = "/tmp/go-build8/b001/exe/a";
    let late_out = "/tmp/go-build9/b001/exe/a";
    go_link(&p, 8301, 300, 1000, shell_out, 3);
    go_link(&p, 8302, 8020, 1000, other_out, 3);
    go_link(&p, 8303, 8030, 1000, toolexec_out, 4);
    p.lineage.ingest_spawn_event(&go_exec(
        8304,
        8000,
        1000,
        GO_LINK,
        &[GO_LINK, "-o", twice_out, "-o", twice_out, "/x/_pkg_.a"],
        3,
        true,
    ));
    let home_link = "/home/u/sdk/go1.23.0/pkg/tool/linux_amd64/link";
    p.lineage.ingest_spawn_event(&go_exec(
        8305,
        8000,
        1000,
        home_link,
        &[home_link, "-o", home_out, "/x/_pkg_.a"],
        3,
        true,
    ));
    // another packaged toolchain's linker than the go's own; the go's own
    // linker without its image (not a root-only tree's, as the kernel ran it)
    let other_root_out = "/tmp/go-build10/b001/exe/a";
    let unrooted_out = "/tmp/go-build11/b001/exe/a";
    let link_121 = "/usr/lib/go-1.21/pkg/tool/linux_amd64/link";
    p.lineage.ingest_spawn_event(&go_exec(
        8307,
        8000,
        1000,
        link_121,
        &[link_121, "-o", other_root_out, "/x/_pkg_.a"],
        3,
        true,
    ));
    p.lineage.ingest_spawn_event(&go_exec(
        8308,
        8000,
        1000,
        GO_LINK,
        &[GO_LINK, "-o", unrooted_out, "/x/_pkg_.a"],
        3,
        false,
    ));
    // a link noted only after the exec it would vouch for
    go_link(&p, 8306, 8000, 1000, late_out, 7);
    let mut pid = 9200;
    for image in [
        "/tmp/go-build7/b7/wrap",
        "/tmp/go-build1/b1/x",
        shell_out,
        other_out,
        toolexec_out,
        twice_out,
        home_out,
        late_out,
        other_root_out,
        unrooted_out,
    ] {
        pid += 1;
        let e = go_exec(pid, 8000, 1000, image, &[image], 6, false);
        let d = p.decide_in(&e, PostureKind::Engaged).expect("a decision");
        assert_eq!(d.verdict.rule_id, "R001_ExecFromTmp", "{image}");
        assert_eq!(
            (d.verdict.severity, d.verdict.action.clone()),
            (Severity::High, ResponseAction::Log),
            "{image}: the person's record, the kill held"
        );
        assert_eq!(
            d.primary().held_action,
            Some(ResponseAction::KillProcessTree),
            "{image}"
        );
        let d = p.decide_in(&e, PostureKind::Combat).expect("a decision");
        assert_eq!(
            d.verdict.action,
            ResponseAction::KillProcessTree,
            "{image}: COMBAT"
        );
    }
}

/// The review of #576 (F1): the packaged `go`'s own build output is a
/// person's code only for a person's account. A service account's `go run`
/// from `/tmp` (`www-data`, `GOCACHE=/tmp/…`: the account has no home) or
/// `/var/tmp`, linked and run by the packaged `go` as for a person, is
/// R001's (R003's) kill in every posture, COMBAT included; root's is judged
/// as before (High, the kill held below COMBAT, given back there). Fails on
/// the head of #576 (Low for both).
#[test]
fn a_service_account_s_or_root_s_go_build_output_stays_judged() {
    let p = prod("");
    let go = "/usr/lib/go-1.22/bin/go";
    for (uid, shell, go_pid, rule, out) in [
        (
            33,
            400,
            8100,
            "R001_ExecFromTmp",
            "/tmp/go-build1/b001/exe/implant",
        ),
        (
            33,
            400,
            8100,
            "R003_ExecFromVarTmp",
            "/var/tmp/go-build2/b001/exe/implant",
        ),
        (
            0,
            410,
            8110,
            "R001_ExecFromTmp",
            "/tmp/go-build3/b001/exe/implant",
        ),
    ] {
        p.lineage
            .ingest_spawn_event(&go_exec(shell, 1, uid, "/usr/bin/dash", &["sh"], 1, true));
        p.lineage.ingest_spawn_event(&go_exec(
            go_pid,
            shell,
            uid,
            go,
            &["go", "run", "/tmp/i.go"],
            2,
            true,
        ));
        go_link(&p, go_pid + 1, go_pid, uid, out, 3);
        let e = go_exec(go_pid + 2, go_pid, uid, out, &[out], 5, false);
        for posture in [
            PostureKind::Observing,
            PostureKind::Engaged,
            PostureKind::Combat,
        ] {
            let d = p.decide_in(&e, posture).expect("a decision");
            let m = d
                .matches
                .iter()
                .find(|m| m.rule_id == rule)
                .unwrap_or_else(|| panic!("the rule must match in every posture: {:?}", ids(&d)));
            assert_ne!(
                m.verdict.severity,
                Severity::Low,
                "go-built output is never Low here"
            );
            if uid == 0 && posture < PostureKind::Combat {
                // root's: R009's record first, R001's kill held (lot 278)
                assert_eq!(
                    m.held_action,
                    Some(ResponseAction::KillProcessTree),
                    "root's kill is held before COMBAT"
                );
            } else {
                assert_eq!(
                    (d.verdict.action.clone(), d.responses.len()),
                    (ResponseAction::KillProcessTree, 1),
                    "the kill is one response"
                );
            }
        }
    }
}

/// Lot 372: what Go 1.21 and later pass the linker for a `go 1.18` main
/// module (`-X=runtime.godebugDefault=…`: every GODEBUG changed since) —
/// Go 1.26's (Ubuntu 26.04) and Go 1.24's (Debian 13), as `cmd/go`
/// computes them from `internal/godebugs`.
const GODEBUG_GO126_GO118: &str = "asynctimerchan=1,containermaxprocs=0,cryptocustomrand=1,\
    decoratemappings=0,gotestjsonbuildtext=1,gotypesalias=0,httpcookiemaxnum=0,\
    httplaxcontentlength=1,httpmuxgo121=1,httpservecontentkeepheaders=1,multipathtcp=0,netedns0=0,\
    panicnil=1,randseednop=0,rsa1024min=0,tls10server=1,tls3des=1,tlsmlkem=0,tlsrsakex=1,\
    tlssecpmlkem=0,tlssha1=1,tlsunsafeekm=1,updatemaxprocs=0,urlmaxqueryparams=0,\
    urlstrictcolons=0,winreadlinkvolume=0,winsymlink=0,x509keypairleaf=0,x509negativeserial=1,\
    x509rsacrt=0,x509sha256skid=0,x509usepolicies=0";
const GODEBUG_GO124_GO118: &str = "asynctimerchan=1,gotestjsonbuildtext=1,gotypesalias=0,\
    httplaxcontentlength=1,httpmuxgo121=1,httpservecontentkeepheaders=1,multipathtcp=0,netedns0=0,\
    panicnil=1,randseednop=0,rsa1024min=0,tls10server=1,tls3des=1,tlsmlkem=0,tlsrsakex=1,\
    tlsunsafeekm=1,winreadlinkvolume=0,winsymlink=0,x509keypairleaf=0,x509negativeserial=1,\
    x509rsacrt=0,x509usepolicies=0";

/// Lot 372: the argv the sensor reads of `link` as `go` runs it for `out`
/// (`cmd/go`'s `ld`: `-o`, `-importcfg`, the ldflags, the main package),
/// `args` given after `-o <out>` instead when not empty: its first
/// `ARGV_LEN - 1` bytes, cut as the kernel's blob is parsed.
fn cut_link_argv(link: &str, out: &str, godebug: &str, args: &[&str]) -> Vec<String> {
    let dir = out.trim_end_matches(|c| c != '/');
    let dir = dir.strip_suffix("exe/").unwrap_or(dir);
    let tail = if args.is_empty() {
        vec![
            "-importcfg".to_string(),
            format!("{dir}importcfg.link"),
            format!("-X=runtime.godebugDefault={godebug}"),
            "-buildmode=exe".into(),
            format!("-buildid={0}/{0}/{0}/{0}", "Zx3Qm0aT9bK2cR7wP1dE"),
            "-extld=gcc".into(),
            format!("{dir}_pkg_.a"),
        ]
    } else {
        args.iter().map(|a| a.to_string()).collect()
    };
    let mut blob = [link, "-o", out].map(String::from).to_vec();
    blob.extend(tail);
    let mut blob = blob.join("\0").into_bytes();
    blob.push(0);
    let kept = common::wire::ARGV_LEN - 1;
    assert!(
        blob.len() > kept,
        "the link's argv passes the sensor's buffer"
    );
    nn_model::parse_argv_blob(&blob[..kept], kept as u16)
}

/// Lot 372: `link` (`link_pid`) as `go_pid` runs it, uid `uid`, at `ts`,
/// with the cut `argv` ([`cut_link_argv`]) the sensor reads (`rooted`: its
/// image a root-only tree's).
fn go_link_cut(p: &Prod, (link_pid, go_pid, uid): (u32, u32, u32), argv: &[String], ts: u64) {
    let link = argv[0].as_str();
    let mut e = go_exec(link_pid, go_pid, uid, link, &[], ts, true);
    if let Event::ProcessSpawn {
        argv: a,
        argv_truncated,
        ..
    } = &mut e
    {
        *a = argv.to_vec();
        *argv_truncated = true;
    }
    p.lineage.ingest_spawn_event(&e);
}

/// Lot 372 (the rc7 soak on Ubuntu 26.04: R001 High, a would-have kill in
/// ENGAGED, at `go test`'s `…/b078/calc.test` and `go run`'s
/// `…/b001/exe/nncorpus`; Low on Go 1.18 as lot 369 meant): since Go 1.21
/// `go` passes its linker every GODEBUG changed since the main module's `go`
/// line, so the link's argv passes the sensor's buffer and comes cut —
/// lot 369 read the output of a whole argv only, so it noted no link. Not
/// Go 1.24's executable cache: a `go run` whose program is cached runs it
/// from `GOCACHE` itself, and no test binary is cached. The cut argv in the
/// `go` command's own shape (`link -o <target> -importcfg …`) names the
/// output; every other fact of lot 369's identity is unchanged: Low, never
/// killed, in every posture, on Go 1.26 and 1.24. Fails on main (High).
#[test]
fn go_test_and_go_run_with_a_cut_link_argv_are_recorded_low() {
    let p = prod("");
    let go = "/usr/lib/go-1.26/bin/go";
    let link = "/usr/lib/go-1.26/pkg/tool/linux_amd64/link";
    p.lineage
        .ingest_spawn_event(&go_exec(300, 1, 1000, "/usr/bin/bash", &["bash"], 1, true));
    // the go command's own argv cut too (a long list of packages)
    let mut go_test = go_exec(
        8000,
        300,
        1000,
        go,
        &["go", "test", "-count=1", "./a"],
        2,
        true,
    );
    if let Event::ProcessSpawn { argv_truncated, .. } = &mut go_test {
        *argv_truncated = true;
    }
    p.lineage.ingest_spawn_event(&go_test);
    let built = [
        (
            "/tmp/go-build3497956760/b078/calc.test",
            GODEBUG_GO126_GO118,
        ),
        (
            "/tmp/go-build477568886/b001/exe/nncorpus",
            GODEBUG_GO126_GO118,
        ),
        (
            "/tmp/go-build1147089945/b072/calc.test",
            GODEBUG_GO124_GO118,
        ),
        ("/var/tmp/go-build77/b001/exe/nncorpus", GODEBUG_GO124_GO118),
    ];
    for (i, (out, godebug)) in (0u32..).zip(built) {
        let argv = cut_link_argv(link, out, godebug, &[]);
        assert_eq!(
            argv.get(2).map(String::as_str),
            Some(out),
            "the output kept whole"
        );
        go_link_cut(&p, (8100 + i, 8000, 1000), &argv, 3);
    }
    let mut pid = 9000;
    for posture in [
        PostureKind::Observing,
        PostureKind::Alerted,
        PostureKind::Engaged,
        PostureKind::Combat,
    ] {
        for (image, _) in built {
            pid += 1;
            let e = go_exec(pid, 8000, 1000, image, &[image], 5, false);
            let d = p.decide_in(&e, posture).expect("a decision");
            assert_eq!(
                (
                    d.verdict.severity,
                    d.verdict.action.clone(),
                    d.responses.len()
                ),
                (Severity::Low, ResponseAction::Log, 0),
                "{posture} {image}"
            );
        }
    }
}

/// Lot 372: a cut link argv vouches for nothing outside the `go` command's
/// own shape, and lot 369's other facts still decide — judged as before
/// (the person's High, the kill held below COMBAT; the service account's
/// kill): a second output option among the arguments kept, the output the
/// last argument kept (it may be cut), `-o` not first, a cut link run by a
/// shell or by a `go` a `GOTOOLCHAIN` switch downloaded into the module
/// cache (its own linker there), a service account's `go run`, and a
/// binary dropped in a `go-build` directory with no link at all.
#[test]
fn a_cut_link_argv_outside_go_s_own_shape_stays_judged() {
    let p = prod("");
    let go = "/usr/lib/go-1.26/bin/go";
    let link = "/usr/lib/go-1.26/pkg/tool/linux_amd64/link";
    let toolchain = "/home/u/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64";
    let tc_go = format!("{toolchain}/bin/go");
    let tc_link = format!("{toolchain}/pkg/tool/linux_amd64/link");
    p.lineage
        .ingest_spawn_event(&go_exec(300, 1, 1000, "/usr/bin/bash", &["bash"], 1, true));
    p.lineage
        .ingest_spawn_event(&go_exec(400, 1, 33, "/usr/bin/dash", &["sh"], 1, true));
    for (pid, ppid, uid, exe) in [
        (8000, 300, 1000, go),
        (8010, 300, 1000, tc_go.as_str()),
        (8020, 400, 33, go),
    ] {
        p.lineage
            .ingest_spawn_event(&go_exec(pid, ppid, uid, exe, &["go", "run", "."], 2, true));
    }
    let long = format!("-X=runtime.godebugDefault={GODEBUG_GO126_GO118}");
    let two = "/tmp/go-build1/b001/exe/a";
    let last = format!("/tmp/go-build2/b001/exe/{}", "a".repeat(500));
    let order = "/tmp/go-build3/b001/exe/a";
    let shell = "/tmp/go-build4/b001/exe/a";
    let switched = "/tmp/go-build5/b001/exe/a";
    let service = "/tmp/go-build6/b001/exe/a";
    let dropped = "/tmp/go-build7/b001/exe/a";
    let cfg = ["-importcfg", "/tmp/go-build1/b001/importcfg.link"];
    for (ids, argv) in [
        (
            (8101, 8000, 1000),
            cut_link_argv(
                link,
                two,
                "",
                &[cfg[0], cfg[1], "-o", "/tmp/x", long.as_str()],
            ),
        ),
        (
            (8102, 8000, 1000),
            cut_link_argv(link, &last, "", &[long.as_str()]),
        ),
        ((8103, 8000, 1000), {
            let mut v = cut_link_argv(link, order, GODEBUG_GO126_GO118, &[]);
            v.swap(1, 3);
            v.swap(2, 4);
            v
        }),
        (
            (8104, 300, 1000),
            cut_link_argv(link, shell, GODEBUG_GO126_GO118, &[]),
        ),
        (
            (8105, 8010, 1000),
            cut_link_argv(&tc_link, switched, GODEBUG_GO126_GO118, &[]),
        ),
        (
            (8106, 8020, 33),
            cut_link_argv(link, service, GODEBUG_GO126_GO118, &[]),
        ),
    ] {
        go_link_cut(&p, ids, &argv, 3);
    }
    let mut pid = 9200;
    for (go_pid, uid, image) in [
        (8000, 1000, two),
        (8000, 1000, last.as_str()),
        (8000, 1000, order),
        (8000, 1000, shell),
        (8010, 1000, switched),
        (8000, 1000, dropped),
    ] {
        pid += 1;
        let e = go_exec(pid, go_pid, uid, image, &[image], 6, false);
        let d = p.decide_in(&e, PostureKind::Engaged).expect("a decision");
        assert_eq!(d.verdict.rule_id, "R001_ExecFromTmp", "{image}");
        assert_eq!(
            (d.verdict.severity, d.verdict.action.clone()),
            (Severity::High, ResponseAction::Log),
            "{image}: the person's record, the kill held"
        );
        assert_eq!(
            d.primary().held_action,
            Some(ResponseAction::KillProcessTree),
            "{image}"
        );
    }
    let e = go_exec(9300, 8020, 33, service, &[service], 6, false);
    let d = p.decide_in(&e, PostureKind::Engaged).expect("a decision");
    assert_eq!(
        (d.verdict.rule_id.as_str(), d.verdict.action.clone()),
        ("R001_ExecFromTmp", ResponseAction::KillProcessTree),
        "the service account's go run: killed"
    );
}

/// Lot 283b: a person's exec from /tmp (uid 1000: `go test`'s binary, an
/// AppImage's AppRun) is R001's High record below COMBAT, its kill held and
/// given back by COMBAT or a signed `enforce`; the same program run by a
/// system account (`www-data`, uid 33: a web shell's payload) is killed in
/// every posture, as before. R003 likewise for /var/tmp.
#[test]
fn a_person_s_exec_from_tmp_is_recorded_a_system_account_s_is_killed() {
    let p = prod("");
    for (rule, path) in [
        ("R001_ExecFromTmp", "/tmp/go-build1/b001/calc.test"),
        ("R003_ExecFromVarTmp", "/var/tmp/app/AppRun"),
    ] {
        for posture in [
            PostureKind::Observing,
            PostureKind::Alerted,
            PostureKind::Engaged,
        ] {
            let d = p
                .decide_in(&spawn_as(1000, "calc.test", path), posture)
                .expect("a decision");
            assert_eq!(d.verdict.rule_id, rule, "{posture}");
            assert_eq!(d.verdict.action, ResponseAction::Log, "{rule} {posture}");
            assert_eq!(d.verdict.severity, Severity::High, "{rule} {posture}");
            assert!(
                d.responses.is_empty(),
                "{rule} {posture}: {:?}",
                d.responses
            );
            assert_eq!(
                d.primary().held_action,
                Some(ResponseAction::KillProcessTree)
            );
            let d = p
                .decide_in(&spawn_as(33, "calc.test", path), posture)
                .expect("a decision");
            assert_eq!(d.verdict.rule_id, rule, "{posture}");
            assert_eq!(
                d.verdict.action,
                ResponseAction::KillProcessTree,
                "{rule} {posture}"
            );
            assert_eq!(d.responses.len(), 1, "{rule} {posture}");
        }
        let d = p
            .decide_in(&spawn_as(1000, "calc.test", path), PostureKind::Combat)
            .expect("a decision");
        assert_eq!(d.verdict.action, ResponseAction::KillProcessTree, "{rule}");
        let d = prod(&format!("enforce {rule}\n"))
            .decide_in(&spawn_as(1000, "calc.test", path), PostureKind::Observing)
            .expect("a decision");
        assert_eq!(d.verdict.action, ResponseAction::KillProcessTree, "{rule}");
        assert!(
            d.verdict
                .reasoning
                .contains("enforced by the signed per-rule policy")
        );
    }
}

/// Review of #493 (A1): R009's posture hold never stands in for the kill
/// another rule had on the same root exec before lot 278 — a shell copied
/// to /tmp or a home (R017), the module, capability and namespace tools
/// (R011, R012, R013) run by root from there are killed in every posture,
/// as on main, R009's and R001's records held beside them.
#[test]
fn r009_s_posture_hold_keeps_the_tool_rules_kills_of_a_root_exec() {
    let p = prod("");
    for (comm, path, rule) in [
        ("bash", "/tmp/.x/bash", "R017_ShellFromNonstandardPath"),
        ("sh", "/home/u/sh", "R017_ShellFromNonstandardPath"),
        ("insmod", "/tmp/insmod", "R011_KernelModuleTooling"),
        ("setcap", "/tmp/setcap", "R012_SetcapTooling"),
        ("nsenter", "/tmp/nsenter", "R013_NamespaceEscapeTooling"),
    ] {
        for posture in [
            PostureKind::Observing,
            PostureKind::Alerted,
            PostureKind::Engaged,
            PostureKind::Combat,
        ] {
            let d = p
                .decide_in(&spawn_as(0, comm, path), posture)
                .unwrap_or_else(|| panic!("{path}: a decision"));
            assert!(
                d.responses
                    .iter()
                    .any(|r| (r.rule_id == rule || r.also.contains(&rule))
                        && matches!(
                            r.action,
                            ResponseAction::KillProcess | ResponseAction::KillProcessTree
                        )),
                "{path} in {posture}: {rule}'s kill runs: {:?} {:?}",
                d.responses,
                ids(&d)
            );
            let r009 = d
                .matches
                .iter()
                .find(|m| m.rule_id == "R009_RootExecFromUserPath")
                .expect("R009 matched");
            if posture < PostureKind::Combat {
                assert_eq!(r009.verdict.action, ResponseAction::Log, "{path} {posture}");
            }
        }
    }
}

/// Review of #493 (note f): in COMBAT the root exec R009 holds below it is
/// killed — its tree, R009's response, on the production engine.
#[test]
fn in_combat_r009_kills_a_root_exec_from_a_home_or_tmp() {
    let p = prod("");
    for path in ["/home/u/payload", "/tmp/payload", "/var/tmp/payload"] {
        let d = p
            .decide_in(&spawn_as(0, "payload", path), PostureKind::Combat)
            .expect("a decision");
        assert_eq!(d.verdict.rule_id, "R009_RootExecFromUserPath", "{path}");
        assert_eq!(d.responses.len(), 1, "{path}: {:?}", d.responses);
        assert_eq!(d.responses[0].action, ResponseAction::KillProcessTree);
        assert_eq!(d.responses[0].rule_id, "R009_RootExecFromUserPath");
    }
}

/// NET-007 (Medium) used to win over NET-009 (High): a large internal TCP
/// transfer got Medium, and NET-009's UDP sum never grew.
#[test]
fn shadow_net009_sees_internal_flows_past_net007() {
    let p = prod("");
    let d = p
        .decide(&net_flow(7003, [10, 1, 2, 3], 8080, 6, 10 * SEC, 200 << 20))
        .expect("a decision");
    assert_eq!(
        ids(&d),
        [
            "NN-L-NET-007_Rfc1918FromUnusualProc",
            "NN-L-NET-009_ByteAnomaly"
        ]
    );
    assert_eq!(d.verdict.rule_id, "NN-L-NET-009_ByteAnomaly");
    assert_eq!(d.verdict.severity, Severity::High);
    // UDP: 101 datagrams of 1 MiB to an internal host, 1 s apart (the
    // sum is kept 10 minutes).
    let mut net009 = Vec::new();
    for i in 0..101u64 {
        let d = p
            .decide(&net_flow(
                7004,
                [10, 1, 2, 4],
                5353,
                17,
                (100 + i) * SEC,
                1 << 20,
            ))
            .expect("NET-007 at least");
        if ids(&d).contains(&"NN-L-NET-009_ByteAnomaly") {
            net009.push(i);
        }
    }
    assert_eq!(net009, [100], "the sum crosses 100 MiB on the 101st");
}

/// Lab PR 235: CHAIN-007 completed on a late exec silenced the exec's own
/// R001 / R009.
#[test]
fn shadow_chain007_late_exec_keeps_r001_and_r009() {
    let p = prod("");
    let mut read = fim_event(
        "/root/.gnupg/private-keys-v1.d/k.key",
        nn_model::telemetry::FimOp::Opened,
        7005,
        0,
        11 * SEC,
    );
    if let Event::Fim(fe) = &mut read {
        fe.modifier_comm = "stager".into();
        fe.modifier_exe = Some("/tmp/.s/stager".into());
    }
    p.decide(&read);
    let mut connect = net_flow(7005, [203, 0, 113, 9], 443, 6, 12 * SEC, 1024);
    if let Event::NetFlow(nf) = &mut connect {
        nf.phase = nn_model::telemetry::FlowPhase::Connect;
        nf.uid = 0;
        nf.comm = "stager".into();
        nf.exe = Some("/tmp/.s/stager".into());
    }
    let on_connect = p.decide(&connect).expect("CHAIN-001");
    assert!(ids(&on_connect).contains(&"NN-L-CHAIN-001_CredReadThenEgress"));
    let mut exec = spawn_as(0, "stager", "/tmp/.s/stager");
    if let Event::ProcessSpawn {
        pid,
        timestamp_ns,
        start_ns,
        ..
    } = &mut exec
    {
        *pid = 7005;
        *timestamp_ns = 10 * SEC;
        *start_ns = 9 * SEC;
    }
    let d = p.decide(&exec).expect("the late exec");
    let got = ids(&d);
    for want in [
        "NN-L-CHAIN-007_TmpCredExfilSequence",
        "R001_ExecFromTmp",
        "R009_RootExecFromUserPath",
    ] {
        assert!(got.contains(&want), "{want}: {got:?}");
    }
    assert_eq!(d.verdict.rule_id, "NN-L-CHAIN-007_TmpCredExfilSequence");
    assert_eq!(
        d.responses.len(),
        1,
        "one kill of one tree: {:?}",
        d.responses
    );
    assert_eq!(d.responses[0].action, ResponseAction::KillProcessTree);
}

/// Lab PR 244: the CI ordering of the e2e on the production engine — a
/// `/tmp` program's connect judged before its exec record. The late exec's
/// decision names NN-L-CHAIN-002 (primary, the egress's time) with R001,
/// one kill of the tree; the flow's close gets no second chain verdict; a
/// credential read stamped between the exec and the connect, processed
/// last, upgrades the flow to NN-L-CHAIN-007; nothing more: two chain
/// verdicts, the two-step one first.
#[test]
fn a_late_exec_completes_chain002_and_the_flow_gets_two_chain_verdicts() {
    use nn_model::telemetry::{FimOp, FlowPhase};
    let p = prod("");
    let flow = |phase| {
        let mut e = net_flow(7006, [100, 64, 20, 9], 443, 6, 12 * SEC, 1024);
        if let Event::NetFlow(nf) = &mut e {
            nf.phase = phase;
            nf.comm = "dropper".into();
            nf.exe = Some("/tmp/.s/dropper".into());
        }
        e
    };
    let exec = |ts| {
        let mut e = spawn_as(1000, "dropper", "/tmp/.s/dropper");
        if let Event::ProcessSpawn {
            pid,
            timestamp_ns,
            start_ns,
            ..
        } = &mut e
        {
            *pid = 7006;
            *timestamp_ns = ts;
            *start_ns = 9 * SEC;
        }
        e
    };
    let read = |ts| {
        fim_event(
            "/home/u/.gnupg/private-keys-v1.d/k.key",
            FimOp::Opened,
            7006,
            1000,
            ts,
        )
    };
    let chains = |d: Option<super::combine::Decision>| -> Vec<&'static str> {
        d.map(|d| {
            ids(&d)
                .into_iter()
                .filter(|id| id.starts_with("NN-L-CHAIN-"))
                .collect()
        })
        .unwrap_or_default()
    };
    assert!(chains(p.decide(&flow(FlowPhase::Connect))).is_empty());
    let d = p.decide(&exec(10 * SEC)).expect("the late exec");
    let got = ids(&d);
    for want in ["NN-L-CHAIN-002_TmpExecThenEgress", "R001_ExecFromTmp"] {
        assert!(got.contains(&want), "{want}: {got:?}");
    }
    assert_eq!(d.verdict.rule_id, "NN-L-CHAIN-002_TmpExecThenEgress");
    assert_eq!(
        (d.verdict.event_pid, d.verdict.timestamp_ns),
        (7006, 12 * SEC),
        "the verdict names the egress"
    );
    assert_eq!(
        d.responses.len(),
        1,
        "one kill of one tree: {:?}",
        d.responses
    );
    assert_eq!(d.responses[0].action, ResponseAction::KillProcessTree);
    assert!(chains(p.decide(&flow(FlowPhase::Closed))).is_empty());
    // Lab PR 267 (R12a): the late read gives the flow CHAIN-007 and the
    // CHAIN-001 it has in kernel order, as the exec gave it CHAIN-002.
    assert_eq!(
        chains(p.decide(&read(11 * SEC))),
        [
            "NN-L-CHAIN-007_TmpCredExfilSequence",
            "NN-L-CHAIN-001_CredReadThenEgress"
        ]
    );
    assert!(chains(p.decide(&read(11 * SEC + 5))).is_empty());
    assert!(chains(p.decide(&exec(10 * SEC + 5))).is_empty());
}

/// R020's reverse shell: the shell of a web server, stdio on a socket it
/// connected out.
fn reverse_shell(uid: u32, pid: u32) -> Event {
    let mut e = spawn_as(uid, "bash", "/usr/bin/bash");
    if let Event::ProcessSpawn {
        pid: p,
        ppid,
        stdio,
        exe,
        ..
    } = &mut e
    {
        *p = pid;
        *ppid = pid - 1;
        exe.path = "/usr/bin/bash".into();
        stdio.own = nn_model::StdioSocket {
            read: true,
            inet_fds: 3,
            outbound: true,
            proto: 6,
            peer: Some("203.0.113.7:4444".parse().unwrap()),
        };
    }
    e
}

/// Without a policy a held kill stays held; `enforce` gives it back;
/// `alert`, `audit`, `off` and an exemption by uid do what they say.
#[test]
fn the_policy_modes_on_a_held_kill() {
    let mode = |policy: &str| {
        let p = prod(policy);
        p.decide(&reverse_shell(33, 7101)).map(|d| {
            (
                d.verdict.action.clone(),
                d.primary().applied.name(),
                d.audit_only(),
            )
        })
    };
    assert_eq!(
        mode(""),
        Some((ResponseAction::Log, "builtin", false)),
        "held without a policy"
    );
    assert_eq!(
        mode("enforce R020\n"),
        Some((ResponseAction::KillProcessTree, "enforce", false))
    );
    assert_eq!(
        mode("alert R020\n"),
        Some((ResponseAction::Log, "alert", false))
    );
    assert_eq!(
        mode("audit R020\n"),
        Some((ResponseAction::Log, "audit", true))
    );
    assert_eq!(mode("off R020\n"), None);
    assert_eq!(
        mode("enforce R020\nexempt R020 uid 33\n"),
        Some((ResponseAction::Log, "exempt", true))
    );
    // Another uid is not exempt.
    let p = prod("enforce R020\nexempt R020 uid 33\n");
    let d = p.decide(&reverse_shell(34, 7201)).unwrap();
    assert_eq!(d.verdict.action, ResponseAction::KillProcessTree);
    // The other rules keep their response under a policy that names R020
    // only: R001's kill of a system account's /tmp exec.
    let d = p.decide(&spawn_as(33, "payload", "/tmp/payload")).unwrap();
    assert_eq!(d.verdict.action, ResponseAction::KillProcessTree);
    assert_eq!(d.primary().applied.name(), "builtin");
}

/// A policy swapped between two events applies from the next one.
#[test]
fn a_policy_swap_applies_from_the_next_event() {
    let p = prod("");
    let e = reverse_shell(33, 7301);
    assert_eq!(p.decide(&e).unwrap().verdict.action, ResponseAction::Log);
    p.engine
        .policy()
        .install(super::rule_policy::parse("enforce R020\n").unwrap());
    assert_eq!(
        p.decide(&reverse_shell(33, 7302)).unwrap().verdict.action,
        ResponseAction::KillProcessTree
    );
}

/// The same stream gives the same decisions on several threads at once,
/// each on its own engine, under a policy with an exemption.
#[test]
fn decisions_are_deterministic_across_threads() {
    let run = || {
        let p = prod("enforce R020\nexempt R020 uid 33\nalert NN-L-FIM-004\n");
        let mut out = Vec::new();
        for (i, e) in [
            reverse_shell(33, 7501),
            reverse_shell(34, 7503),
            fim_event(
                "/home/u/.ssh/authorized_keys",
                nn_model::telemetry::FimOp::Created,
                7505,
                1000,
                SEC,
            ),
            spawn("payload", "/tmp/payload"),
        ]
        .iter()
        .enumerate()
        {
            out.push(format!(
                "{i} {:?}",
                p.decide(e)
                    .map(|d| (ids(&d), d.verdict.reasoning, d.verdict.action))
            ));
        }
        out
    };
    let first = run();
    let threads: Vec<_> = (0..4).map(|_| std::thread::spawn(run)).collect();
    for t in threads {
        assert_eq!(t.join().unwrap(), first);
    }
}
// ── Bug hunt 1.3 (editions 1.2/1.3): BUG45, BUG62 ───────────────────────

/// What [`bug45_run`] saw: the decision at the connect, the flows in the
/// ledger after it, the snapshot's decision and its chain matches.
struct Bug45 {
    at_connect: Option<super::combine::Decision>,
    noted: usize,
    snapshot: Option<super::combine::Decision>,
    chains: Vec<&'static str>,
}

/// BUG45: a `/tmp` dropper re-executes the store's own client (same
/// process, LD_PRELOAD): its flows are no longer a staged image's
/// (NN-L-NET-008), its read is the client's (FIM-017 leaves it alone), the
/// `TmpExec` stays on its key (NN-L-CHAIN-002). It connects (CHAIN-002 at
/// the connect, as `policy` makes it), then reads a key while the session
/// is open (`read`), and the flow is snapshotted (CM-02 b).
fn bug45_run(policy: &str, read: bool) -> Bug45 {
    use nn_model::telemetry::{FimOp, FlowPhase};
    let p = prod(policy);
    let start = 100 * SEC;
    let mut exec = spawn_as(1000, "dropper", "/tmp/dropper");
    if let Event::ProcessSpawn {
        pid,
        start_ns,
        timestamp_ns,
        ..
    } = &mut exec
    {
        *pid = 4500;
        *start_ns = start - SEC;
        *timestamp_ns = start - SEC;
    }
    let _ = p.decide(&exec);
    let mut reexec = exec.clone();
    if let Event::ProcessSpawn {
        comm,
        filename,
        timestamp_ns,
        ..
    } = &mut reexec
    {
        *comm = "gpg".into();
        *filename = "/usr/bin/gpg".into();
        *timestamp_ns = start - SEC / 2;
    }
    let _ = p.decide(&reexec);
    let row = |phase| tcp_row(4500, "/usr/bin/gpg", "93.184.216.34", 443, start, phase);
    let at_connect = p.decide(&row(FlowPhase::Connect));
    let noted = p.engine.open_flows_with_verdicts();
    if read {
        let read = fim_event(
            "/root/.gnupg/private-keys-v1.d/abc.key",
            FimOp::Opened,
            4500,
            1000,
            start + 30 * SEC,
        );
        assert!(
            p.decide(&read)
                .is_none_or(|d| d.verdict.action == ResponseAction::Log),
            "the client's read is not acted on"
        );
    }
    let snapshot = p.decide(&row(FlowPhase::Snapshot));
    let chains = snapshot
        .as_ref()
        .map(|d| {
            ids(d)
                .into_iter()
                .filter(|id| id.starts_with("NN-L-CHAIN-"))
                .collect()
        })
        .unwrap_or_default();
    Bug45 {
        at_connect,
        noted,
        snapshot,
        chains,
    }
}

const CHAIN_001: &str = "NN-L-CHAIN-001_CredReadThenEgress";
const CHAIN_002: &str = "NN-L-CHAIN-002_TmpExecThenEgress";
const CHAIN_007: &str = "NN-L-CHAIN-007_TmpCredExfilSequence";

fn kills(d: &Option<super::combine::Decision>) -> bool {
    d.as_ref()
        .is_some_and(|d| d.verdict.action == ResponseAction::KillProcessTree)
}

/// BUG45: under a signed policy that turns NN-L-CHAIN-002 `off` (or
/// exempts the process's uid from it), the dropper's connect draws no
/// chain verdict; the credential read it makes while the session is open
/// completes CHAIN-001/CHAIN-007 at the snapshot, and the process tree is
/// killed. On main the off match took the flow's chain verdict: nothing.
#[test]
fn an_off_chain_at_the_connect_leaves_the_flow_to_the_other_chains() {
    for policy in [
        "off NN-L-CHAIN-002_TmpExecThenEgress\n",
        "exempt NN-L-CHAIN-002_TmpExecThenEgress uid 1000\n",
    ] {
        let r = bug45_run(policy, true);
        assert!(
            r.at_connect.as_ref().is_none_or(|d| !d
                .matches
                .iter()
                .any(|m| m.rule_id.starts_with("NN-L-CHAIN-") && m.acts())),
            "{policy}: no chain acts at the connect"
        );
        assert!(
            r.chains.contains(&CHAIN_001) && r.chains.contains(&CHAIN_007),
            "{policy}: {:?} (ledger {})",
            r.chains,
            r.noted
        );
        assert!(kills(&r.snapshot), "{policy}");
    }
}

/// BUG45: a rule the policy turns off, or whose exemption covers the
/// actor, leaves nothing in the flow ledger (on main the off chain left
/// the flow noted).
#[test]
fn an_off_rule_alone_leaves_no_flow_in_the_ledger() {
    for policy in [
        "off NN-L-CHAIN-002_TmpExecThenEgress\n",
        "exempt NN-L-CHAIN-002_TmpExecThenEgress uid 1000\n",
    ] {
        let r = bug45_run(policy, false);
        assert_eq!(r.noted, 0, "{policy}");
    }
    // control: the built-in CHAIN-002 answers the flow at the connect (a
    // kill), and it is noted
    let r = bug45_run("", false);
    assert!(kills(&r.at_connect));
    assert_eq!(r.noted, 1);
    assert!(r.chains.is_empty(), "one chain verdict per flow");
}

/// BUG45 (decision of 10/11/2026): CHAIN-002 in `alert` (a `Log` at the
/// connect, its kill not run) keeps the flow's chains for a verdict that
/// acts: the read on the open session draws CHAIN-001/CHAIN-007's kill at
/// the snapshot. The alert chain itself is not repeated there.
#[test]
fn an_alert_chain_at_the_connect_does_not_take_a_later_kill() {
    let r = bug45_run("alert NN-L-CHAIN-002_TmpExecThenEgress\n", true);
    let at_connect = r.at_connect.as_ref().expect("CHAIN-002 alerts");
    assert_eq!(ids(at_connect), [CHAIN_002]);
    assert_eq!(at_connect.verdict.action, ResponseAction::Log);
    assert_eq!(r.noted, 1);
    assert!(kills(&r.snapshot), "{:?}", r.chains);
    assert!(r.chains.contains(&CHAIN_001) && r.chains.contains(&CHAIN_007));
    assert!(!r.chains.contains(&CHAIN_002), "{:?}", r.chains);
}

/// BUG45: a chain answer that was only a record holds the flow against
/// another record — no read, no new chain verdict at the snapshot: the
/// alert CHAIN-002 is not recorded again (same strength), as before.
#[test]
fn a_record_only_chain_answer_is_not_repeated_on_the_open_flow() {
    let r = bug45_run("alert NN-L-CHAIN-002_TmpExecThenEgress\n", false);
    assert_eq!(r.noted, 1);
    assert!(r.chains.is_empty(), "{:?}", r.chains);
}

/// Related to BUG45 (the triage, default config): the store's own client
/// (FIM-017 leaves its reads alone) running the attacker's code. An aged
/// NN-L-CHAIN-001 record at the connect (a read 400 s before it: High,
/// Log) no longer keeps a fresh credential read on the open session from
/// CHAIN-001's kill at the snapshot (CM-02 b). Once that kill answered the
/// flow, no chain answers it again.
#[test]
fn an_aged_chain_record_does_not_take_a_fresh_reads_kill() {
    use nn_model::telemetry::{FimOp, FlowPhase};
    let p = prod("");
    let s0 = 1_000 * SEC;
    let mut exec = spawn_as(1000, "gpg", "/usr/bin/gpg");
    if let Event::ProcessSpawn {
        pid,
        start_ns,
        timestamp_ns,
        ..
    } = &mut exec
    {
        *pid = 4600;
        *start_ns = s0;
        *timestamp_ns = s0;
    }
    let _ = p.decide(&exec);
    let read = |ts| {
        fim_event(
            "/root/.gnupg/private-keys-v1.d/abc.key",
            FimOp::Opened,
            4600,
            1000,
            ts,
        )
    };
    assert!(
        p.decide(&read(s0 + SEC))
            .is_none_or(|d| d.verdict.action == ResponseAction::Log)
    );
    let connect = s0 + 401 * SEC;
    let row = |phase| tcp_row(4600, "/usr/bin/gpg", "93.184.216.34", 443, connect, phase);
    let at_connect = p.decide(&row(FlowPhase::Connect)).expect("the aged record");
    assert_eq!(ids(&at_connect), [CHAIN_001]);
    assert_eq!(
        (
            at_connect.verdict.action.clone(),
            at_connect.verdict.severity
        ),
        (ResponseAction::Log, Severity::High)
    );
    // no new read: the aged record is not repeated
    assert!(
        p.decide(&row(FlowPhase::Snapshot))
            .is_none_or(|d| !ids(&d).iter().any(|id| id.starts_with("NN-L-CHAIN-")))
    );
    assert!(
        p.decide(&read(connect + 30 * SEC))
            .is_none_or(|d| d.verdict.action == ResponseAction::Log)
    );
    let snap = p.decide(&row(FlowPhase::Snapshot));
    assert!(
        kills(&snap),
        "a fresh read on the open session drew no kill"
    );
    assert_eq!(snap.as_ref().map(ids), Some(vec![CHAIN_001]));
    // the kill answered the flow: no chain again, at a snapshot or the close
    for phase in [FlowPhase::Snapshot, FlowPhase::Closed] {
        assert!(
            p.decide(&row(phase))
                .is_none_or(|d| !ids(&d).iter().any(|id| id.starts_with("NN-L-CHAIN-"))),
            "{phase:?}"
        );
    }
}

/// BUG62 on the production engine: a process (the store's own client, so
/// FIM-017 does not act) reads a credential store, re-executes an image
/// named `su` 15, 16 or 64 times (same pid and start: that many `PrivEsc`
/// on its key), then connects: CHAIN-001 kills it every time. On main the
/// kill was gone from 16 re-execs on, and nothing on the way acted.
#[test]
fn sixteen_su_reexecs_keep_chain001_on_the_production_engine() {
    use nn_model::telemetry::{FimOp, FlowPhase};
    let run = |reexecs: u64| {
        let p = prod("");
        let s0 = 1_000 * SEC;
        let exec_as = |comm: &str, path: &str, ts: u64| {
            let mut e = spawn_as(1000, comm, path);
            if let Event::ProcessSpawn {
                pid,
                start_ns,
                timestamp_ns,
                ..
            } = &mut e
            {
                *pid = 4700;
                *start_ns = s0;
                *timestamp_ns = ts;
            }
            e
        };
        let mut acted = Vec::new();
        let mut judge = |e: &Event| {
            if let Some(d) = p.decide(e) {
                if d.verdict.action != ResponseAction::Log {
                    acted.push((ids(&d), d.verdict.action.clone()));
                }
            }
        };
        judge(&exec_as("gpg", "/usr/bin/gpg", s0));
        judge(&fim_event(
            "/root/.gnupg/private-keys-v1.d/abc.key",
            FimOp::Opened,
            4700,
            1000,
            s0 + SEC,
        ));
        for i in 0..reexecs {
            judge(&exec_as(
                "su",
                "/home/u/.local/bin/su",
                s0 + 2 * SEC + i * SEC / 10,
            ));
        }
        let connect = s0 + 30 * SEC;
        let d = p.decide(&tcp_row(
            4700,
            "/usr/bin/gpg",
            "93.184.216.34",
            443,
            connect,
            FlowPhase::Connect,
        ));
        (acted, d.map(|d| (ids(&d), d.verdict.action.clone())))
    };
    for reexecs in [15, 16, 64] {
        let (acted, at_connect) = run(reexecs);
        assert!(acted.is_empty(), "{reexecs}: {acted:?}");
        assert!(
            at_connect.as_ref().is_some_and(
                |(ids, a)| ids.contains(&CHAIN_001) && *a == ResponseAction::KillProcessTree
            ),
            "{reexecs}: {at_connect:?}"
        );
    }
}
