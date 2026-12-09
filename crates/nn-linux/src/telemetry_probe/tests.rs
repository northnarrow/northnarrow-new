use super::*;
use nn_model::FsProtectOperation;

use crate::audit::AgentSigningKey;
use crate::boot::degradation;

const AGENT: u32 = 4_000;
const CHILD: u32 = 4_242;
const EXE: &str = "/usr/local/bin/northnarrow-agent";
const TARGET: u32 = 4_300;
const FROM: u64 = 1_000_000;
const UNTIL: u64 = 2_000_000;
const TS: u64 = 1_500_000;

fn window() -> Window {
    Window {
        pid: CHILD,
        from_ns: FROM,
        until_ns: UNTIL,
    }
}

/// Lot 302: the slots of the deny hooks a round attempts (every one that
/// is not an attach check).
fn attempt_slots() -> Vec<usize> {
    (0..deny::HOOK_COUNT)
        .filter(|i| matches!(deny::HOOKS[*i].check, deny::Check::Attempt { .. }))
        .collect()
}

/// Lot 302: the self-test's targets' keys in a test.
fn keys() -> deny::TargetKeys {
    deny::TargetKeys {
        dir: (0x0080_0001, 77),
        files: deny::file::PROTECTED
            .iter()
            .enumerate()
            .map(|(i, f)| (*f, (0x0080_0001, 100 + i as u64)))
            .collect(),
    }
}

/// Lot 302: the refusals of a round whose every deny attempt ran.
fn deny() -> deny::DenyExpect {
    deny::DenyExpect::new(&attempt_slots(), &keys(), TARGET, None)
}

fn probe_with_round(nonce: &str) -> TelemetryProbe {
    let p = TelemetryProbe::for_tests(Duration::from_secs(60));
    p.open_round_for_tests(nonce, AGENT, EXE, window(), Some(deny()));
    p
}

/// The child's report of a round whose every step ran (lot 302: every deny
/// attempt refused; the owner's signal is refused silently, `sent`).
fn full_report_text() -> String {
    let mut s = "file=ok\ndns=ok\ntcp=ok\nio_uring=ok\nbpf=ok\nfim=ok\n".to_string();
    for i in attempt_slots() {
        let h = &deny::HOOKS[i];
        let w = if h.hook == "file_send_sigiotask" {
            "sent"
        } else {
            "refused"
        };
        s.push_str(&format!("deny.{}={w}\n", h.hook));
    }
    s
}

fn full_report() -> ChildReport {
    ChildReport::parse(&full_report_text())
}

/// The attach checks of a healthy host.
fn checks_ok() -> Vec<(Sensor, Outcome)> {
    Sensor::ALL
        .into_iter()
        .filter(|s| !s.live())
        .map(|s| (s, Outcome::Seen))
        .collect()
}

/// R13 (lab PR 271), lot 280c: the self-test's word for the manifest —
/// pending until a round ends, then each sensor's own; stale for all when
/// no round ends.
#[test]
fn the_probe_s_word_on_each_sensor() {
    let every = Duration::from_secs(60);
    let probe = TelemetryProbe::for_tests(every);
    let words = |p: &TelemetryProbe| -> Vec<ProbeState> {
        p.states().into_iter().map(|(_, s)| s).collect()
    };
    assert_eq!(words(&probe), [ProbeState::Pending; SENSORS]);
    let names: Vec<String> = probe.states().into_iter().map(|(n, _)| n).collect();
    assert_eq!(
        names,
        [
            "exec",
            "file_open",
            "dns",
            "exec_check",
            "tcp_connect",
            "net_listen",
            "net_inbound",
            "tls_hello",
            "io_uring",
            "bpf",
            "fim",
            "deny",
            "module_load",
            "exploit_guard",
            "dns_answer"
        ]
    );
    assert_eq!(probe.rounds(), 0);
    let now = Instant::now();
    {
        let mut st = probe.tracker.lock();
        st.rounds = 1;
        st.word = [Some(ProbeState::Seen); SENSORS];
        st.word[Sensor::Dns as usize] = Some(ProbeState::Gap);
        st.word[Sensor::IoUring as usize] = Some(ProbeState::NotExercised);
        st.last_round = Some(now);
    }
    let w = words(&probe);
    assert_eq!(w[Sensor::Exec as usize], ProbeState::Seen);
    assert_eq!(w[Sensor::Dns as usize], ProbeState::Gap);
    assert_eq!(w[Sensor::IoUring as usize], ProbeState::NotExercised);
    assert_eq!(probe.rounds(), 1);
    // the review of #479, X2: no round ended for two of its longest
    // intervals and the deadline — stale, whatever it said last
    assert_eq!(stale_after(every), Duration::from_secs(149));
    let at = |d: Duration| -> Vec<ProbeState> {
        probe
            .states_at(now + d)
            .into_iter()
            .map(|(_, s)| s)
            .collect()
    };
    assert_eq!(at(stale_after(every))[0], ProbeState::Seen, "at the bound");
    assert_eq!(
        at(stale_after(every) + Duration::from_secs(1)),
        [ProbeState::Stale; SENSORS]
    );
    // a probe whose first round never ends goes stale past its first
    // round's time and the bound
    let never = TelemetryProbe::for_tests(every);
    let first = Duration::from_secs(FIRST_ROUND_SECS);
    let started = never.started;
    assert_eq!(
        never.states_at(started + first + stale_after(every))[0].1,
        ProbeState::Pending
    );
    assert_eq!(
        never.states_at(started + first + stale_after(every) + Duration::from_secs(1))[0].1,
        ProbeState::Stale
    );
}

/// Lot 280c (the brief's first named test): each live sensor's self-test
/// sees its event — the events one round's child makes, as the pipeline
/// decodes them, are each taken by the tap (never judged) and each live
/// sensor is seen; the round ends with every sensor seen, nothing signed.
#[test]
fn each_sensor_s_self_test_sees_its_event() {
    let nonce = &make_nonce().unwrap();
    let probe = probe_with_round(nonce);
    for (sensor, e) in round_events_for_tests(nonce, AGENT, EXE, CHILD, TS, Some(&deny())) {
        assert!(probe.observe(&e), "{sensor:?} not taken: {e:?}");
    }
    let live: Vec<Sensor> = Sensor::ALL.into_iter().filter(|s| s.live()).collect();
    assert_eq!(probe.seen_for_tests(), live, "every live sensor, each once");
    let attempted: Vec<&str> = attempt_slots()
        .into_iter()
        .map(|i| deny::HOOKS[i].hook)
        .collect();
    assert_eq!(
        probe.deny_seen_for_tests(),
        attempted,
        "lot 302: every deny hook's refusal, each once"
    );
    let (notes, deny_notes) =
        probe.end_round_for_tests(&full_report(), &checks_ok(), Duration::ZERO, None);
    assert!(notes.is_empty(), "{notes:?}");
    // no link state in the test: the attach checks say nothing
    assert!(
        deny_notes.iter().all(|n| matches!(
            n,
            deny::Note::NotExercised { slot, .. }
                if matches!(deny::HOOKS[*slot].check, deny::Check::AttachOnly { .. })
        )),
        "{deny_notes:?}"
    );
    assert!(probe.states().iter().all(|(_, w)| *w == ProbeState::Seen));
    for (hook, w) in probe.deny_states() {
        if attempted.contains(&hook.as_str()) {
            assert_eq!(w, ProbeState::Seen, "{hook}");
        }
    }
    // lot 302: one refusal arrived — `fs_protect`'s word (the round's
    // refusals reach the pipeline), and that hook's only
    let probe = probe_with_round(nonce);
    let events = round_events_for_tests(nonce, AGENT, EXE, CHILD, TS, Some(&deny()));
    let signal = events
        .iter()
        .find(|(_, e)| {
            matches!(
                e,
                Event::FsProtectDenial {
                    operation: FsProtectOperation::Signal,
                    ..
                }
            )
        })
        .unwrap();
    assert!(probe.observe(&signal.1));
    assert!(probe.seen_for_tests().contains(&Sensor::Deny));
    assert_eq!(probe.deny_seen_for_tests(), ["task_kill"]);
    assert!(
        !probe.observe(&signal.1),
        "matched once: a second is judged"
    );
}

/// Lot 280c: what is taken is the child's own, of its steps' shape, within
/// its lifetime, at most as many as its steps make — anything else is
/// judged as any process's (a process the child's pid named after it, a
/// connect off the host, an event of the deny's kind on another target).
#[test]
fn only_the_child_s_own_events_of_its_steps_are_taken() {
    let nonce = &make_nonce().unwrap();
    let events = round_events_for_tests(nonce, AGENT, EXE, CHILD, TS, Some(&deny()));
    let of = |s: Sensor| {
        events
            .iter()
            .find(|(x, _)| *x == Some(s))
            .unwrap()
            .1
            .clone()
    };
    // another pid, the same time
    let other = round_events_for_tests(nonce, AGENT, EXE, CHILD + 1, TS, Some(&deny()));
    let probe = probe_with_round(nonce);
    for (s, e) in &other {
        // (lot 302: the target's spawn is the target's, whoever the child)
        let by_content = matches!(
            s,
            Some(Sensor::Exec) | Some(Sensor::FileOpen) | Some(Sensor::Dns)
        ) || matches!(
            e,
            Event::FileOpen { .. } | Event::ExecCheck { .. } | Event::ProcessSpawn { .. }
        );
        if !by_content {
            assert!(!probe.observe(e), "another pid's {s:?} taken");
        }
    }
    // outside the child's lifetime: after its reap the pid may be anyone's
    let late = round_events_for_tests(nonce, AGENT, EXE, CHILD, UNTIL + 1, Some(&deny()));
    let probe = probe_with_round(nonce);
    for (s, e) in &late {
        if !matches!(
            e,
            Event::ProcessSpawn { .. } | Event::FileOpen { .. } | Event::DnsQuery { .. }
        ) {
            assert!(!probe.observe(e), "an event after the reap taken: {s:?}");
        }
    }
    // a connect off the host, by the child: judged
    let probe = probe_with_round(nonce);
    let mut off = of(Sensor::TcpConnect);
    if let Event::TcpConnect { dst_addr, .. } = &mut off {
        dst_addr[..4].copy_from_slice(&[203, 0, 113, 9]);
    }
    assert!(!probe.observe(&off));
    // a denial on another target: judged
    let mut other_target = of(Sensor::Deny);
    if let Event::FsProtectDenial { target_ino, .. } = &mut other_target {
        *target_ino = 1;
    }
    assert!(!probe.observe(&other_target));
    let mut create = events
        .iter()
        .find(|(_, e)| {
            matches!(
                e,
                Event::FsProtectDenial {
                    operation: FsProtectOperation::Create,
                    ..
                }
            )
        })
        .unwrap()
        .1
        .clone();
    if let Event::FsProtectDenial { target_ino, .. } = &mut create {
        *target_ino += 1;
    }
    assert!(
        !probe.observe(&create),
        "a create refused in another directory"
    );
    // another round's nonce, another parent
    let other = make_nonce().unwrap();
    assert_ne!(other, *nonce);
    let wrong = round_events_for_tests(&other, AGENT + 1, EXE, CHILD, TS, Some(&deny()));
    let probe = probe_with_round(nonce);
    for (s, e) in &wrong {
        if matches!(
            e,
            Event::ProcessSpawn { .. } | Event::ExecCheck { .. } | Event::DnsQuery { .. }
        ) {
            assert!(!probe.observe(e), "another round's {s:?} taken");
        }
    }
    // the round's nonce from another parent, the agent's path exec'd by
    // another process: judged
    let probe = probe_with_round(nonce);
    let mut spawn = of(Sensor::Exec);
    if let Event::ProcessSpawn { ppid, .. } = &mut spawn {
        *ppid = AGENT + 1;
    }
    assert!(!probe.observe(&spawn), "the nonce from another parent");
    let mut check = of(Sensor::ExecCheck);
    if let Event::ExecCheck { filename, .. } = &mut check {
        *filename = "/tmp/northnarrow-agent".into();
    }
    assert!(!probe.observe(&check), "another path");
    let mut check = of(Sensor::ExecCheck);
    if let Event::ExecCheck { pid, .. } = &mut check {
        *pid = CHILD + 1;
    }
    assert!(!probe.observe(&check), "another child of the agent");
    let mut bpf = of(Sensor::Bpf);
    if let Event::BpfSyscall { cmd, .. } = &mut bpf {
        *cmd = common::bpf_cmd::BPF_PROG_LOAD;
    }
    assert!(!probe.observe(&bpf), "a program load by the child");
    let mut signal = of(Sensor::Deny);
    if let Event::FsProtectDenial { target_dev, .. } = &mut signal {
        *target_dev = libc::SIGTERM as u64;
    }
    assert!(!probe.observe(&signal), "another signal");
    // at most what the step makes: a second connect is judged
    let probe = probe_with_round(nonce);
    assert!(probe.observe(&of(Sensor::TcpConnect)));
    assert!(!probe.observe(&of(Sensor::TcpConnect)), "one connect only");
    assert!(probe.observe(&of(Sensor::Exec)));
    assert!(!probe.observe(&of(Sensor::Exec)), "one exec only");
    // no round open: nothing taken
    let idle = TelemetryProbe::for_tests(Duration::from_secs(60));
    for (_, e) in &events {
        assert!(!idle.observe(e));
    }
    // a late event of the round just ended: taken, not counted (the round
    // missed everything: its degradations go to the registry, one per
    // process — held for the test)
    let _g = degradation::TEST_LOCK.lock();
    let probe = probe_with_round(nonce);
    probe.end_round_for_tests(&full_report(), &checks_ok(), Duration::ZERO, None);
    assert!(probe.observe(&of(Sensor::Bpf)), "late, still the child's");
    // lot 302: a late refusal of the round just ended: taken, never counted
    // for the open one
    let next = Window {
        pid: CHILD + 7,
        from_ns: UNTIL + 1,
        until_ns: u64::MAX,
    };
    probe.open_round_for_tests(nonce, AGENT, EXE, next, Some(deny()));
    assert!(probe.observe(&of(Sensor::Deny)), "late refusal taken");
    assert!(
        !probe.seen_for_tests().contains(&Sensor::Deny),
        "the open round's word untouched"
    );
    assert!(probe.deny_seen_for_tests().is_empty());
    assert_eq!(
        probe.tracker.lock().late_taken,
        2,
        "the bpf row, the refusal"
    );
    assert!(probe.states()[Sensor::Bpf as usize].1 == ProbeState::Missed);
    degradation::reset_for_tests();
}

/// Lot 280c: a sensor whose source does not run is not exercised — the
/// start's list of the pumps and drains; the file-open word speaks for the
/// LSM sensor or the tracepoint that carries its events.
#[test]
fn a_sensor_whose_source_does_not_run_is_not_exercised() {
    let p = TelemetryProbe::for_tests(Duration::from_secs(60));
    assert!(p.source_runs(Sensor::TlsHello), "not known yet: expected");
    p.set_running(&["process_spawn", "file_open", "tcp_connect"]);
    assert!(p.source_runs(Sensor::Exec));
    assert!(p.source_runs(Sensor::FileOpen), "the tracepoint carries it");
    assert!(!p.source_runs(Sensor::TlsHello));
    assert!(!p.source_runs(Sensor::Deny));
    p.set_running(&["open_sensor"]);
    assert!(p.source_runs(Sensor::FileOpen));
    assert!(!p.source_runs(Sensor::TcpConnect));
}

/// Lot 280c: the drains' tag — a row of the child within its lifetime is
/// the self-test's (not written to the signed logs, counted); the round
/// before stays tagged for its late rows.
#[test]
fn the_drains_skip_the_child_s_rows() {
    let tag = SelfTestTag::default();
    assert!(!tag.is_self_test(CHILD, TS));
    assert!(!tag.is_self_test(0, 0), "no child yet: no pid is one");
    tag.open(Window {
        pid: 0,
        from_ns: FROM,
        until_ns: u64::MAX,
    });
    assert!(!tag.is_self_test(0, TS), "a round before its spawn");
    tag.open(Window {
        pid: CHILD,
        from_ns: FROM,
        until_ns: u64::MAX,
    });
    assert!(tag.is_self_test(CHILD, TS), "while it runs");
    tag.close(UNTIL);
    assert!(tag.skip(CHILD, TS));
    assert!(!tag.skip(CHILD, UNTIL + 1), "after its reap");
    assert!(!tag.skip(CHILD + 1, TS), "another pid");
    assert!(!tag.skip(0, TS), "no pid");
    assert_eq!(tag.skipped(), 1);
    tag.open(Window {
        pid: CHILD + 7,
        from_ns: UNTIL + 10,
        until_ns: UNTIL + 20,
    });
    assert!(tag.is_self_test(CHILD, TS), "the round before");
    assert!(tag.is_self_test(CHILD + 7, UNTIL + 15));
    tag.open(Window::default());
    assert!(!tag.is_self_test(CHILD, TS), "two rounds back");
}

fn open_log(dir: &Path) -> Arc<Mutex<AuditLog>> {
    let key = AgentSigningKey::load_or_bootstrap(&dir.join("agent.sig")).unwrap();
    Arc::new(Mutex::new(
        AuditLog::open(&dir.join("audit.log"), key, [7u8; 16]).unwrap(),
    ))
}

fn rows(dir: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(dir.join("audit.log"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .collect()
}

/// Lot 280c (the brief's second named test): a sensor whose events are
/// dropped (its ring's events never reach the tap, as the debug-trigger
/// build's `debug-ring-drop` does) gives the signed degradation in the
/// first round — `sensor_selftest`, the sensor and the step named, the
/// word `missed` —, the alert in the second (`sensor_selftest_alert`, the
/// word `gap`), nothing more in the third; seen again, the degradation is
/// withdrawn and the return signed.
#[test]
fn a_sensor_whose_events_are_dropped_gives_the_signed_degradation_then_the_alert() {
    let _g = degradation::TEST_LOCK.lock();
    degradation::reset_for_tests();
    let dir = tempfile::tempdir().unwrap();
    let log = open_log(dir.path());
    let probe = TelemetryProbe::for_tests(Duration::from_secs(60));
    let word = |p: &TelemetryProbe| {
        p.states()
            .into_iter()
            .find(|(n, _)| n == "tcp_connect")
            .unwrap()
            .1
    };
    let round = |dropped: bool| {
        let nonce = make_nonce().unwrap();
        probe.open_round_for_tests(&nonce, AGENT, EXE, window(), Some(deny()));
        for (s, e) in round_events_for_tests(&nonce, AGENT, EXE, CHILD, TS, Some(&deny())) {
            if dropped && s == Some(Sensor::TcpConnect) {
                continue; // the tcp_connect ring's events dropped
            }
            assert!(probe.observe(&e));
        }
        probe
            .end_round_for_tests(&full_report(), &checks_ok(), Duration::ZERO, Some(&log))
            .0
    };
    // round 1: the signed degradation
    let notes = round(true);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(matches!(
        &notes[0],
        Note::Degraded {
            sensor: Sensor::TcpConnect,
            ..
        }
    ));
    assert_eq!(word(&probe), ProbeState::Missed);
    let degraded: Vec<serde_json::Value> = rows(dir.path())
        .into_iter()
        .filter(|r| r["extra"]["kind"] == "subsystem_degraded")
        .collect();
    assert_eq!(degraded.len(), 1);
    let extra = &degraded[0]["extra"];
    assert_eq!(extra["source"], DEGRADATION_SOURCE);
    let detail = extra["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("tcp_connect (tcp_connect): self-test step `a connect to the child's loopback listener` missed"),
        "{detail}"
    );
    assert!(
        degradation::snapshot()
            .iter()
            .any(|l| l.starts_with("sensor_selftest: tcp_connect"))
    );
    // round 2: the alert
    let notes = round(true);
    assert!(
        matches!(
            &notes[..],
            [Note::Alert {
                sensor: Sensor::TcpConnect,
                ..
            }]
        ),
        "{notes:?}"
    );
    assert_eq!(word(&probe), ProbeState::Gap);
    let alerts: Vec<serde_json::Value> = rows(dir.path())
        .into_iter()
        .filter(|r| r["op"] == AUDIT_OP_ALERT)
        .collect();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["extra"]["sensor"], "tcp_connect");
    assert_eq!(alerts[0]["extra"]["rounds_missed"], 2);
    assert_eq!(alerts[0]["result"], "detected");
    // round 3: still silent, nothing new signed
    let before = rows(dir.path()).len();
    let notes = round(true);
    assert!(
        matches!(&notes[..], [Note::StillSilent { rounds: 3, .. }]),
        "{notes:?}"
    );
    assert_eq!(rows(dir.path()).len(), before);
    // round 4: seen again — the return signed, the degradation withdrawn
    let notes = round(false);
    assert!(
        matches!(
            &notes[..],
            [Note::Restored {
                sensor: Sensor::TcpConnect,
                rounds: 3
            }]
        ),
        "{notes:?}"
    );
    assert_eq!(word(&probe), ProbeState::Seen);
    assert!(
        rows(dir.path())
            .iter()
            .any(|r| r["op"] == AUDIT_OP_RESTORED && r["extra"]["rounds_missed"] == 3)
    );
    assert!(
        !degradation::snapshot()
            .iter()
            .any(|l| l.starts_with("sensor_selftest")),
        "{:?}",
        degradation::snapshot()
    );
    degradation::reset_for_tests();
}

/// Lot 280c: a step that could not run says nothing of its sensor (not
/// exercised: a window open for the deny, io_uring off, a source that does
/// not run); a deny step not refused is a miss by itself; an attach check's
/// verdict is its sensor's; the round's cost over its budget is signed
/// until a round is back under it.
#[test]
fn a_step_that_cannot_run_is_not_exercised_and_a_deny_let_through_is_missed() {
    let all_seen = [true; SENSORS];
    let runs = |_: Sensor| true;
    let o = outcomes(&all_seen, &full_report(), false, &checks_ok(), &runs);
    assert!(o.iter().all(|x| *x == Outcome::Seen), "{o:?}");
    // a window open: the deny is not exercised
    let o = outcomes(&all_seen, &full_report(), true, &checks_ok(), &runs);
    assert!(matches!(&o[Sensor::Deny as usize], Outcome::NotExercised(w) if w.contains("window")));
    // io_uring switched off
    let r = ChildReport::parse(
        &full_report_text().replace("io_uring=ok", "io_uring=skipped: errno 1 (EPERM)"),
    );
    let o = outcomes(&all_seen, &r, false, &checks_ok(), &runs);
    assert!(
        matches!(&o[Sensor::IoUring as usize], Outcome::NotExercised(w) if w.contains("errno 1"))
    );
    // each step that could not be made: its sensor (or sensors) not exercised
    for (key, sensors) in [
        ("file", &[Sensor::FileOpen][..]),
        ("dns", &[Sensor::Dns]),
        (
            "tcp",
            &[
                Sensor::TcpConnect,
                Sensor::NetListen,
                Sensor::NetInbound,
                Sensor::TlsHello,
            ],
        ),
        ("bpf", &[Sensor::Bpf]),
        ("fim", &[Sensor::Fim]),
    ] {
        let text =
            full_report_text().replace(&format!("{key}=ok"), &format!("{key}=skipped: errno 30"));
        let o = outcomes(
            &all_seen,
            &ChildReport::parse(&text),
            false,
            &checks_ok(),
            &runs,
        );
        for s in Sensor::ALL {
            assert_eq!(
                matches!(&o[s as usize], Outcome::NotExercised(w) if w.contains("errno 30")),
                sensors.contains(&s),
                "{key}: {s:?}"
            );
        }
    }
    // lot 302: `fs_protect`'s word is the round's refusals arriving — a
    // deny attempt let through is its hook's miss (the deny self-test's),
    // not the source's; no attempt refused: not exercised; refused and none
    // arrived: missed
    let one_done =
        full_report_text().replace("deny.inode_create=refused", "deny.inode_create=done");
    let o = outcomes(
        &all_seen,
        &ChildReport::parse(&one_done),
        false,
        &checks_ok(),
        &runs,
    );
    assert_eq!(o[Sensor::Deny as usize], Outcome::Seen);
    let none: String = full_report_text()
        .lines()
        .map(|l| match l.split_once('=') {
            Some((k, _)) if k.starts_with("deny.") => format!("{k}=done\n"),
            _ => format!("{l}\n"),
        })
        .collect();
    let o = outcomes(
        &all_seen,
        &ChildReport::parse(&none),
        false,
        &checks_ok(),
        &runs,
    );
    assert!(
        matches!(&o[Sensor::Deny as usize], Outcome::NotExercised(w) if w.contains("no deny attempt was refused")),
        "{:?}",
        o[Sensor::Deny as usize]
    );
    let mut no_record = all_seen;
    no_record[Sensor::Deny as usize] = false;
    let o = outcomes(&no_record, &full_report(), false, &checks_ok(), &runs);
    assert!(matches!(&o[Sensor::Deny as usize], Outcome::Missed(_)));
    // the owner's signal is refused silently (`sent`): a round whose only
    // attempt it was ran, and its refusal must arrive
    let only_sent =
        "file=ok\ndns=ok\ntcp=ok\nio_uring=ok\nbpf=ok\nfim=ok\ndeny.file_send_sigiotask=sent\n";
    let o = outcomes(
        &no_record,
        &ChildReport::parse(only_sent),
        false,
        &checks_ok(),
        &runs,
    );
    assert!(
        matches!(&o[Sensor::Deny as usize], Outcome::Missed(_)),
        "{:?}",
        o[Sensor::Deny as usize]
    );
    // a step the child did not report (it died): not exercised
    let o = outcomes(
        &all_seen,
        &ChildReport::default(),
        false,
        &checks_ok(),
        &runs,
    );
    for s in [
        Sensor::TcpConnect,
        Sensor::FileOpen,
        Sensor::Dns,
        Sensor::Deny,
    ] {
        assert!(matches!(&o[s as usize], Outcome::NotExercised(_)), "{s:?}");
    }
    assert_eq!(o[Sensor::Exec as usize], Outcome::Seen, "its exec was seen");
    // a source that does not run on this host
    let o = outcomes(&all_seen, &full_report(), false, &checks_ok(), &|s| {
        s != Sensor::TlsHello
    });
    assert!(
        matches!(&o[Sensor::TlsHello as usize], Outcome::NotExercised(w) if w.contains("tls_hello"))
    );
    // nothing seen: every live step that ran is missed
    let o = outcomes(
        &[false; SENSORS],
        &full_report(),
        false,
        &checks_ok(),
        &runs,
    );
    for s in Sensor::ALL {
        assert_eq!(
            matches!(o[s as usize], Outcome::Missed(_)),
            s.live(),
            "{s:?}"
        );
    }
    // an attach check's verdict
    let mut checks = checks_ok();
    checks[0].1 = Outcome::Missed("detached".into());
    let o = outcomes(&all_seen, &full_report(), false, &checks, &runs);
    assert_eq!(
        o[Sensor::ModuleLoad as usize],
        Outcome::Missed("detached".into())
    );
    // the cost: over its budget once signed, back under withdrawn
    let mut st = State::default();
    let seen: [Outcome; SENSORS] = std::array::from_fn(|_| Outcome::Seen);
    let notes = apply(&mut st, &seen, ROUND_CPU_BUDGET + Duration::from_millis(1));
    assert!(matches!(&notes[..], [Note::OverBudget { .. }]), "{notes:?}");
    assert!(
        apply(&mut st, &seen, ROUND_CPU_BUDGET * 2).is_empty(),
        "once"
    );
    assert_eq!(open_details(&st).len(), 1);
    assert_eq!(
        apply(&mut st, &seen, ROUND_CPU_BUDGET),
        [Note::BackUnderBudget]
    );
    assert!(open_details(&st).is_empty());
    // one round missed, then seen: the return signed, the degradation's
    // detail no longer open
    let mut st = State::default();
    let mut once: [Outcome; SENSORS] = std::array::from_fn(|_| Outcome::Seen);
    once[Sensor::Fim as usize] = Outcome::Missed("x".into());
    assert!(matches!(
        &apply(&mut st, &once, Duration::ZERO)[..],
        [Note::Degraded {
            sensor: Sensor::Fim,
            ..
        }]
    ));
    assert_eq!(open_details(&st).len(), 1);
    assert_eq!(
        apply(&mut st, &seen, Duration::ZERO),
        [Note::Restored {
            sensor: Sensor::Fim,
            rounds: 1
        }]
    );
    assert!(open_details(&st).is_empty());
    assert_eq!(st.word[Sensor::Fim as usize], Some(ProbeState::Seen));
    // a step not exercised after a miss keeps the miss open
    let mut st = State::default();
    let mut miss: [Outcome; SENSORS] = std::array::from_fn(|_| Outcome::Seen);
    miss[Sensor::Bpf as usize] = Outcome::Missed("x".into());
    apply(&mut st, &miss, Duration::ZERO);
    miss[Sensor::Bpf as usize] = Outcome::NotExercised("y".into());
    let notes = apply(&mut st, &miss, Duration::ZERO);
    assert!(matches!(
        &notes[..],
        [Note::NotExercised {
            sensor: Sensor::Bpf,
            ..
        }]
    ));
    assert_eq!(st.word[Sensor::Bpf as usize], Some(ProbeState::Missed));
    assert_eq!(open_details(&st).len(), 1);
}

/// Lot 300: since lot 285 the module_load attach check found
/// `module_write_observe` "detached" in every round, on every host (an
/// alert at the second round; seen on 5.15 and 6.12): the check reads the
/// links the agent holds and the `link_*` pins of the pin root
/// (`bpf_defense::live_links`), and the write history's link was pinned in
/// its own directory beside the root and dropped. The programs the check
/// names are the module-load programs the agent attaches, both ways; each
/// is linked where the check reads — a `link_<hook>` pin in the root, or,
/// pinned in a directory of its own, a link the agent holds.
#[test]
fn the_module_load_check_reads_each_of_its_programs_where_it_is_linked() {
    use crate::anti_tamper::bpf_defense::LINK_PIN_PREFIX;
    use crate::anti_tamper::filesystem::{
        MODULE_LOAD_PROGRAMS, MODULE_LOCK_PROGRAM, MODULE_WRITE_PROGRAM,
    };
    let root = Path::new("/sys/fs/bpf/northnarrow");
    let mut attached: Vec<&str> = MODULE_LOAD_PROGRAMS
        .iter()
        .map(|(p, _)| *p)
        .chain([MODULE_WRITE_PROGRAM.0, MODULE_LOCK_PROGRAM.0])
        .collect();
    let mut named = Sensor::ModuleLoad.programs().to_vec();
    attached.sort_unstable();
    named.sort_unstable();
    assert_eq!(
        named, attached,
        "the module_load attach check and the module-load programs the agent attaches differ"
    );
    // the two load hooks and (lot 370) the locks' observer: `link_<hook>`
    // in the root, which the check walks
    for (program, hook) in MODULE_LOAD_PROGRAMS.iter().chain([&MODULE_LOCK_PROGRAM]) {
        let link = antitamper_bpf::lsm_pin_paths(root, hook).1;
        assert_eq!(link.parent(), Some(root), "{program}");
        let name = link.file_name().and_then(|n| n.to_str()).unwrap_or("");
        assert!(name.starts_with(LINK_PIN_PREFIX), "{program}: {name}");
    }
    // the write history's: beside the root — the agent holds it (the
    // pinned link handed back, kept open), and since lot 301 the check
    // walks that directory too (every pin directory beside the root)
    let link = crate::module_writes::link_pin(&crate::module_writes::pin_dir(root));
    assert_ne!(link.parent(), Some(root));
    let mw = include_str!(concat!(
        env!("NN_REPO_ROOT"),
        "/crates/nn-linux/src/module_writes.rs"
    ));
    let mw = &mw[..mw.find("#[cfg(test)]").expect("module_writes' tests")];
    let at = mw
        .find("reattach_fresh_held(ebpf, PROGRAM, HOOK, btf, Some(&dir))")
        .expect("the write history's link is attached and handed back");
    let held = &mw[at..at + 200];
    assert!(held.contains("LINK.set(FdLink::from(link))"), "{held}");
    assert!(
        !mw.contains("reattach_fresh(ebpf, PROGRAM"),
        "a link dropped once pinned"
    );
    // and the check's view takes what the agent holds, and (lot 301) every
    // link pinned in the pin directories, the write history's among them
    let bd = include_str!(concat!(
        env!("NN_REPO_ROOT"),
        "/crates/nn-linux/src/anti_tamper/bpf_defense.rs"
    ));
    let at = bd.find("fn live_links(").expect("live_links");
    let view = &bd[at..at + 700];
    assert!(view.contains("held_objects()"), "{view}");
    assert!(view.contains("pinned_objects(root)"), "{view}");
    let at = bd.find("fn held_objects(").expect("held_objects");
    assert!(bd[at..at + 400].contains("read_dir(\"/proc/self/fd\")"));
}

/// Lot 280c: the attach checks — each loaded program of the sensor has a
/// live link; none loaded is not exercised; and the module count: more
/// modules new in the kernel's list than loads reported is a miss.
#[test]
fn the_attach_checks_and_the_module_count() {
    let own = "# northnarrow-agent pid 1: loaded BPF programs (id name [kept])\n\
               10 module_read_file_observe\n11 module_load_data_observe\n\
               20 epg_lite_capable\n21 epg_lite_commit_creds\n30 dns_answer_v4_ret6\n40 task_kill_deny\n";
    let live: HashSet<u32> = [10, 11, 20, 21, 30].into_iter().collect();
    for s in [Sensor::ModuleLoad, Sensor::ExploitGuard, Sensor::DnsAnswer] {
        assert_eq!(attach_check(s, own, &live), Outcome::Seen, "{s:?}");
    }
    let mut detached = live.clone();
    detached.remove(&21);
    assert!(matches!(
        attach_check(Sensor::ExploitGuard, own, &detached),
        Outcome::Missed(w) if w.contains("epg_lite_commit_creds (id 21)")
    ));
    assert_eq!(
        attach_check(Sensor::ModuleLoad, own, &detached),
        Outcome::Seen
    );
    assert!(matches!(
        attach_check(Sensor::DnsAnswer, "40 task_kill_deny\n", &live),
        Outcome::NotExercised(_)
    ));
    let before = module_names("ext4 1 0 - Live 0x0\nvfat 2 0 - Live 0x0\n");
    let now = module_names("ext4 1 0 - Live 0x0\nnn_test 2 0 - Live 0x0\nzram 3 0 - Live 0x0\n");
    assert_eq!(module_count_check(&before, &now, 2), None);
    let why = module_count_check(&before, &now, 1).unwrap();
    assert!(why.starts_with("2 module(s) new in /proc/modules"), "{why}");
    assert!(
        why.contains("nn_test, zram") && why.contains("1 load(s)"),
        "{why}"
    );
    let after = module_names("ext4 1 0 - Live 0x0\n");
    assert_eq!(
        module_count_check(&now, &after, 0),
        None,
        "modules that left"
    );
}

/// Lot 280c: the TCP steps on loopback (no privilege needed), and the
/// ClientHello's shape the tls_hello sensor reads.
#[test]
fn the_tcp_steps_run_on_loopback_and_the_hello_has_the_sensor_s_shape() {
    let nonce = make_nonce().unwrap();
    assert_eq!(tcp_steps(&nonce), "ok");
    let h = client_hello(&dns_name(&nonce));
    assert_eq!(&h[..3], &[0x16, 0x03, 0x01], "a handshake record");
    assert_eq!(h[5], 0x01, "a ClientHello");
    assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5);
    let hs_len = u32::from_be_bytes([0, h[6], h[7], h[8]]) as usize;
    assert_eq!(hs_len, h.len() - 9);
    let name = dns_name(&nonce);
    assert!(
        h.windows(name.len()).any(|w| w == name.as_bytes()),
        "the SNI"
    );
    assert!(loopback_raw(
        2,
        &[127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    ));
    let mut v6 = [0u8; 16];
    v6[15] = 1;
    assert!(loopback_raw(10, &v6));
    let mut mapped = [0u8; 16];
    mapped[10] = 0xff;
    mapped[11] = 0xff;
    mapped[12] = 127;
    assert!(loopback_raw(10, &mapped));
    assert!(!loopback_raw(
        2,
        &[10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    ));
    assert!(!loopback_raw(10, &[0u8; 16]));
}

#[test]
fn probe_name_stays_below_the_dns_tunnel_rule() {
    let n = make_nonce().unwrap();
    assert!(n.len() <= 16, "{n}");
    let name = dns_name(&n);
    assert!(
        name.split('.').next().unwrap().len() < 20,
        "below NN-L-NET-014's label length"
    );
    assert!(name.len() <= 60, "NN-L-NET-004 length");
}

/// External audit EVD-015 (NN-AUD-278): the nonce is random — no pid,
/// no clock in a name a resolver may see.
#[test]
fn nonce_is_random_not_pid_or_clock() {
    let a = make_nonce().unwrap();
    let b = make_nonce().unwrap();
    assert_ne!(a, b);
    for n in [&a, &b] {
        assert_eq!(n.len(), 2 * NONCE_BYTES, "{n}");
        assert!(
            n.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }
    // 64 random bits: two nonces sharing the pid's hex tail is a
    // 1-in-2^24 accident at most, a clock-and-pid nonce always does it
    let pid = format!("{:x}", std::process::id() & 0xFF_FFFF);
    assert!(
        !(a.ends_with(&pid) && b.ends_with(&pid)),
        "nonce carries the pid: {a} {b}"
    );
}

#[test]
fn dns_packet_is_well_formed() {
    let p = dns_probe_packet("ab.probe.northnarrow.invalid");
    assert_eq!(&p[..12], &[0x4e, 0x4e, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(p[12], 2);
    assert_eq!(&p[13..15], b"ab");
    assert_eq!(p[15], 5);
    assert_eq!(&p[p.len() - 5..], &[0, 0, 1, 0, 1]);
}

/// External audit EVD-015 (NN-AUD-278): a name server must discard the
/// probe, not answer or forward it — a response (`QR`), no recursion
/// asked (`RD` clear), no answer records.
#[test]
fn probe_packet_is_a_response_no_resolver_forwards() {
    let p = dns_probe_packet(&dns_name(&make_nonce().unwrap()));
    assert_eq!(p[2] & DNS_FLAG_QR, DNS_FLAG_QR, "QR set");
    assert_eq!(p[2] & DNS_FLAG_RD, 0, "RD clear");
    assert_eq!(p[2] & 0x78, 0, "opcode QUERY");
    assert_eq!(
        &p[4..12],
        &[0, 1, 0, 0, 0, 0, 0, 0],
        "one question, no records"
    );
}

/// External audit EVD-015 (NN-AUD-278): the datagram goes from loopback
/// to loopback port 53 and carries the probed name after the header,
/// where the sensors read it.
#[test]
fn probe_datagram_stays_on_loopback_and_carries_the_name() {
    assert!(PROBE_DNS_DEST.ip().is_loopback());
    assert_eq!(PROBE_DNS_DEST.port(), 53, "the sensors' filter");
    assert!(PROBE_DNS_SOURCE.ip().is_loopback());
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    listener
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let nonce = make_nonce().unwrap();
    let name = dns_name(&nonce);
    let sent = send_dns_probe(&name, listener.local_addr().unwrap()).unwrap();
    let mut buf = [0u8; 512];
    let (n, from) = listener.recv_from(&mut buf).unwrap();
    assert_eq!(n, sent);
    assert!(from.ip().is_loopback(), "{from}");
    assert_eq!(&buf[..n], &dns_probe_packet(&name)[..]);
    assert_eq!(buf[2] & DNS_FLAG_QR, DNS_FLAG_QR);
    assert_eq!(&buf[13..29], nonce.as_bytes());
}

#[test]
fn interval_env_zero_disables() {
    // SAFETY: no other test of nn-linux writes NN_TELEMETRY_PROBE_SECS;
    // the crate reads the environment through std::env only, whose lock
    // orders this write against those reads.
    unsafe { std::env::set_var(INTERVAL_ENV, "0") };
    assert!(interval_from_env().is_none());
    // SAFETY: as above.
    unsafe { std::env::set_var(INTERVAL_ENV, "3") };
    assert_eq!(
        interval_from_env(),
        Some(Duration::from_secs(DEADLINE_SECS + 1))
    );
    // SAFETY: as above.
    unsafe { std::env::remove_var(INTERVAL_ENV) };
    assert_eq!(
        interval_from_env(),
        Some(Duration::from_secs(DEFAULT_INTERVAL_SECS))
    );
}

/// Lot 280c: every source of the contract has the self-test's word, a
/// sensor's own; the attach checks are the three sources no live event
/// exercises.
#[test]
fn every_source_of_the_contract_has_a_self_test_word() {
    use crate::sensors::contract::SOURCES;
    for c in &SOURCES {
        let word = c.probe.unwrap_or_else(|| panic!("{}: no word", c.source));
        let s = Sensor::ALL
            .into_iter()
            .find(|s| s.name() == word)
            .unwrap_or_else(|| panic!("{}: {word} is no sensor's", c.source));
        assert_eq!(c.attach_check, !s.live(), "{}", c.source);
        assert!(
            s.source() == c.source || c.standby_for == Some(s.source()),
            "{}: {word} speaks for {}",
            c.source,
            s.source()
        );
    }
    for s in Sensor::ALL {
        assert!(
            SOURCES.iter().any(|c| c.probe == Some(s.name())),
            "{s:?} has no source"
        );
        assert_eq!(s.live(), s.programs().is_empty(), "{s:?}");
    }
}

/// Lot 302: the target's exec and the child's are told apart — the target
/// starts before the child's window opens, its pid possibly not known yet
/// when its events reach the tap: an exec check before the child's window
/// is the target's (taken, no word), one in it the child's (the
/// `exec_check` word); the target's spawn is taken by its shape.
#[test]
fn the_target_s_exec_is_not_the_child_s() {
    let nonce = &make_nonce().unwrap();
    let mut pending = deny();
    pending.target = 0; // the target's pid not known yet
    let p = TelemetryProbe::for_tests(Duration::from_secs(60));
    p.open_round_for_tests(nonce, AGENT, EXE, window(), Some(pending));
    let check = |pid: u32, ts: u64| Event::ExecCheck {
        pid,
        ppid: AGENT,
        uid: 0,
        comm: "northnarrow-age".into(),
        filename: EXE.to_string(),
        timestamp_ns: ts,
        exe: Default::default(),
    };
    assert!(
        p.observe(&check(TARGET, FROM - 1)),
        "the target's, before the child's window"
    );
    assert!(!p.seen_for_tests().contains(&Sensor::ExecCheck));
    assert!(p.observe(&check(CHILD, TS)), "the child's");
    assert!(p.seen_for_tests().contains(&Sensor::ExecCheck));
    // the target's pid known: its exec check in the child's window is not
    // the child's
    let p = probe_with_round(nonce);
    assert!(!p.observe(&check(TARGET, TS)), "not the child's word");
    assert!(!p.seen_for_tests().contains(&Sensor::ExecCheck));
    // the target's spawn, by its shape, and its exec check: at most those
    let spawn = deny_events_for_tests(AGENT, EXE, CHILD, TS, &deny())
        .into_iter()
        .find(|(_, e)| matches!(e, Event::ProcessSpawn { .. }))
        .unwrap()
        .1;
    assert!(p.observe(&spawn));
    assert!(p.observe(&check(TARGET, FROM - 1)));
    assert!(!p.observe(&spawn), "no third event of the target's");
}

/// Lot 302 (the first lab round's `exec_check` miss): the child's window
/// opens before its spawn — its exec check reaches the tap before the spawn
/// returns its pid, and an event before the window is the target's or no
/// one's. The window opened after the spawn missed the child's exec check
/// every round.
#[test]
fn the_child_s_window_opens_before_its_spawn() {
    let code = include_str!(concat!(
        env!("NN_REPO_ROOT"),
        "/crates/nn-linux/src/telemetry_probe.rs"
    ));
    let run = &code[code.find("async fn run_round(").unwrap()..];
    let open = run
        .find("r.id.child.from_ns = from_ns;")
        .expect("the window opened");
    let spawn = run.find("cmd.spawn()").expect("the spawn");
    assert!(open < spawn, "the child's window opens before its spawn");
    let target = run
        .find("prepare_deny(probe, env")
        .expect("the target started");
    assert!(target < open, "the target's exec before the child's window");
}

/// Lot 2.8h: a record of the trusted-installer window's ring of a refusal
/// (`kind`), by `tgid` (start `start`), of `op` on `detail` and `dev`.
fn window_record(
    kind: nn_model::WindowRecordKind,
    tgid: u32,
    start: u64,
    op: FsProtectOperation,
    dev: u32,
    detail: u64,
) -> Event {
    Event::WindowRecord {
        tgid,
        start_ticks: start,
        generation: 3,
        kind,
        class: nn_model::WindowClass::Outsider,
        operation: Some(op),
        detail,
        target_dev: dev,
        seq: 1,
        cpu: 0,
        boot_ns: TS,
        frozen_place: None,
        window_root: None,
    }
}

/// The child's start in these tests (`/proc/<pid>/stat`'s ticks).
const CHILD_START: u64 = 35_016;

/// Lot 2.8h (the lab rounds of lots 2.8b–2.8e: 23–27 High `NN-L-AT-002`
/// rows per round inside a window): every refusal of a deny round that the
/// window's ring also wrote — the child, by its tgid and its start, on an
/// attempt the round planned — is the self-test's own, taken by the tap
/// (never NN-L-AT-002's), and each is counted.
#[test]
fn the_child_s_refusals_the_window_s_ring_wrote_are_its_own() {
    let probe = probe_with_round(&make_nonce().unwrap());
    probe.set_child_start_for_tests(CHILD_START);
    let records = deny().records;
    assert!(
        records.len() > 20,
        "a deny round plans every hook's attempt"
    );
    let of = |e: &deny::Expected| {
        window_record(
            nn_model::WindowRecordKind::OutsiderRefused,
            CHILD,
            CHILD_START,
            e.op,
            e.dev
                .map_or(0, |d| u32::try_from(d).expect("a planned device fits")),
            e.ino.unwrap_or(0),
        )
    };
    for e in &records {
        assert!(probe.observe(&of(e)), "the child's {:?} taken", e.op);
    }
    assert_eq!(probe.window_taken_for_tests(), records.len() as u32);
    // the review of #687: one record per planned attempt — a second of any
    // is signed
    for e in &records {
        assert!(!probe.observe(&of(e)), "a second {:?}", e.op);
    }
    assert_eq!(probe.window_taken_for_tests(), records.len() as u32);
    // the deny hooks' proof is still their own refusals: none is seen yet
    assert!(probe.deny_seen_for_tests().is_empty());
}

/// The review of #687 (F2): the window record's device is compared as the
/// refusal's own record's is — another signal to the target, the planned
/// inode number on another device, a BPF object of a kind no step planned
/// are signed — and each planned attempt is taken once: a second map or
/// program handle (the plan cannot name the object's id) is signed.
#[test]
fn a_window_record_is_taken_on_its_planned_device_once_per_attempt() {
    use nn_model::WindowRecordKind as K;
    let probe = probe_with_round(&make_nonce().unwrap());
    probe.set_child_start_for_tests(CHILD_START);
    let rec = |op, dev: u32, detail| {
        window_record(K::OutsiderRefused, CHILD, CHILD_START, op, dev, detail)
    };
    let plan = deny().records;
    let of = |op| plan.iter().find(|e| e.op == op).copied().expect("planned");
    let sig = of(FsProtectOperation::Signal);
    let target = sig.ino.expect("the signal's target");
    let signal = deny::SIGNAL as u32;
    assert!(
        !probe.observe(&rec(sig.op, libc::SIGTERM as u32, target)),
        "another signal"
    );
    let unlink = of(FsProtectOperation::Unlink);
    let (dev, ino) = (
        unlink.dev.expect("a device") as u32,
        unlink.ino.expect("an inode"),
    );
    assert!(
        !probe.observe(&rec(unlink.op, dev + 1, ino)),
        "another device"
    );
    let handle = FsProtectOperation::BpfHandle;
    assert!(
        !probe.observe(&rec(handle, 3, 41)),
        "a BPF object of another kind"
    );
    assert_eq!(probe.window_taken_for_tests(), 0);
    assert!(probe.observe(&rec(sig.op, signal, target)));
    assert!(
        !probe.observe(&rec(sig.op, signal, target)),
        "one per attempt"
    );
    assert!(probe.observe(&rec(unlink.op, dev, ino)));
    assert!(!probe.observe(&rec(unlink.op, dev, ino)), "one per attempt");
    // the map's and the program's step, any id, each once
    assert!(probe.observe(&rec(handle, 1, 41)));
    assert!(!probe.observe(&rec(handle, 1, 42)), "a second map");
    assert!(probe.observe(&rec(handle, 2, 43)));
    assert!(!probe.observe(&rec(handle, 2, 44)), "a second program");
    assert_eq!(probe.window_taken_for_tests(), 4);
    // a device past 32 bits (a major from 4096): the ring carries its low
    // 32 bits, compared as such
    let wide = deny::TargetKeys {
        dir: ((1 << 32) | 0x0080_0001, 77),
        files: Vec::new(),
    };
    let plan = deny::DenyExpect::new(&attempt_slots(), &wide, TARGET, None);
    let probe = TelemetryProbe::for_tests(Duration::from_secs(60));
    probe.open_round_for_tests(&make_nonce().unwrap(), AGENT, EXE, window(), Some(plan));
    probe.set_child_start_for_tests(CHILD_START);
    assert!(
        !probe.observe(&rec(unlink.op, 0x0080_0002, 77)),
        "another device"
    );
    assert!(
        probe.observe(&rec(unlink.op, 0x0080_0001, 77)),
        "its low 32 bits"
    );
}

/// The review of #687 (F2): a window record that arrives after its round
/// ended is taken by the round kept for its late events, as the refusal's
/// own record is; once the next round ended too, it is signed.
#[test]
fn a_late_window_record_is_taken_by_its_round_until_the_next_one_ends() {
    use nn_model::WindowRecordKind as K;
    let _g = degradation::TEST_LOCK.lock();
    let sig = deny()
        .records
        .into_iter()
        .find(|e| e.op == FsProtectOperation::Signal)
        .expect("the signal step");
    let rec = window_record(
        K::OutsiderRefused,
        CHILD,
        CHILD_START,
        sig.op,
        deny::SIGNAL as u32,
        sig.ino.expect("the signal's target"),
    );
    let probe = probe_with_round(&make_nonce().unwrap());
    probe.set_child_start_for_tests(CHILD_START);
    probe.end_round_for_tests(&full_report(), &checks_ok(), Duration::ZERO, None);
    let next = Window {
        pid: CHILD + 7,
        from_ns: UNTIL + 1,
        until_ns: u64::MAX,
    };
    probe.open_round_for_tests(&make_nonce().unwrap(), AGENT, EXE, next, Some(deny()));
    assert!(probe.observe(&rec), "late, the round before's");
    assert!(!probe.observe(&rec), "once");
    assert_eq!(probe.window_taken_for_tests(), 0, "never the open round's");
    probe.end_round_for_tests(&full_report(), &checks_ok(), Duration::ZERO, None);
    let mut again = rec.clone();
    if let Event::WindowRecord { seq, .. } = &mut again {
        *seq = 2;
    }
    assert!(!probe.observe(&again), "two rounds back: signed");
    degradation::reset_for_tests();
}

/// Lot 2.8h: the defence against an outsider holds — a window record is the
/// self-test's only when it names the agent's own child by its tgid AND its
/// start, of an attempt the round planned on its own targets. Another
/// process (a pid reused, another tgid), an unread start, the child's
/// refusal on the agent or on another target, a record that is no refusal,
/// or no deny round: signed as before.
#[test]
fn a_window_record_of_anyone_else_or_of_another_target_stays_signed() {
    use nn_model::WindowRecordKind as K;
    let e = deny()
        .records
        .into_iter()
        .find(|e| e.op == FsProtectOperation::Signal)
        .expect("the signal step");
    let ours = |tgid: u32, start: u64, op: FsProtectOperation, detail: u64| {
        window_record(
            K::OutsiderRefused,
            tgid,
            start,
            op,
            deny::SIGNAL as u32,
            detail,
        )
    };
    let target = e.ino.expect("the signal's target");
    let probe = probe_with_round(&make_nonce().unwrap());
    // its start not read: nothing names the child
    assert!(!probe.observe(&ours(CHILD, CHILD_START, e.op, target)));
    probe.set_child_start_for_tests(CHILD_START);
    // the child's pid, another process's start (the pid reused)
    assert!(!probe.observe(&ours(CHILD, CHILD_START + 1, e.op, target)));
    // another tgid with the child's start
    assert!(!probe.observe(&ours(CHILD + 1, CHILD_START, e.op, target)));
    // the child's signal to the agent, or to another process
    assert!(!probe.observe(&ours(CHILD, CHILD_START, e.op, u64::from(AGENT))));
    assert!(!probe.observe(&ours(CHILD, CHILD_START, e.op, target + 1)));
    // an operation the round did not plan on that target
    assert!(!probe.observe(&ours(
        CHILD,
        CHILD_START,
        FsProtectOperation::CgroupKill,
        target
    )));
    // a record of the ring that refuses nothing, or an eviction
    for k in [K::Close, K::Eviction] {
        assert!(!probe.observe(&window_record(
            k,
            CHILD,
            CHILD_START,
            e.op,
            deny::SIGNAL as u32,
            target
        )));
    }
    assert_eq!(probe.window_taken_for_tests(), 0);
    // the round planned no deny attempt (a host-wide window): nothing taken
    let none = TelemetryProbe::for_tests(Duration::from_secs(60));
    none.open_round_for_tests(&make_nonce().unwrap(), AGENT, EXE, window(), None);
    none.set_child_start_for_tests(CHILD_START);
    assert!(!none.observe(&ours(CHILD, CHILD_START, e.op, target)));
    // the child's own, last: taken
    assert!(probe.observe(&ours(CHILD, CHILD_START, e.op, target)));
}

/// Lot 2.8j: the kernel's record of a fatal signal `sig` from `sender` to
/// the protected `target` at `ts`, let through.
fn fatal_signal(sender: u32, target: u32, sig: u64, ts: u64) -> Event {
    Event::FsProtectDenial {
        pid: sender,
        uid: 0,
        comm: "tokio-rt-worker".into(),
        target_dev: sig,
        target_ino: u64::from(target),
        operation: FsProtectOperation::FatalSignal,
        timestamp_ns: ts,
    }
}

/// Named test (lot 2.8j; the re-check of #688: the agent signed a
/// `fatal_signal` Low at every round, ~1,440 a day per host): the agent's
/// own `SIGKILL` of the round's deny target is the round's — taken, never
/// judged (fails on main: not taken, signed), and also once the round is
/// over (a late record). Any other fatal signal to a protected process
/// stays judged: another sender (PID 1, the child), another target, another
/// signal, a second record of the end, a record outside the target's
/// lifetime (its pid another process's then), a round with no agent pid or
/// no target.
#[test]
fn the_agent_s_own_end_of_the_round_s_target_is_the_round_s() {
    // the round's end reports its unseen steps to the registry
    let _g = degradation::TEST_LOCK.lock();
    let probe = probe_with_round(&make_nonce().unwrap());
    probe.set_target_window_for_tests(FROM, UNTIL);
    for (what, e) in [
        (
            "before the target",
            fatal_signal(AGENT, TARGET, 9, FROM - 1),
        ),
        (
            "after the target",
            fatal_signal(AGENT, TARGET, 9, UNTIL + 1),
        ),
        ("PID 1", fatal_signal(1, TARGET, 9, TS)),
        ("the child", fatal_signal(CHILD, TARGET, 9, TS)),
        ("another target", fatal_signal(AGENT, TARGET + 1, 9, TS)),
        ("SIGTERM", fatal_signal(AGENT, TARGET, 15, TS)),
        ("SIGSTOP", fatal_signal(AGENT, TARGET, 19, TS)),
    ] {
        assert!(!probe.observe(&e), "{what}: taken");
    }
    assert!(probe.observe(&fatal_signal(AGENT, TARGET, 9, TS)));
    assert!(
        !probe.observe(&fatal_signal(AGENT, TARGET, 9, TS + 1)),
        "a second end is judged"
    );
    // a late record of the round before (its round closed)
    let late = TelemetryProbe::for_tests(Duration::from_secs(60));
    late.open_round_for_tests(&make_nonce().unwrap(), AGENT, EXE, window(), Some(deny()));
    late.end_round_for_tests(&full_report(), &checks_ok(), Duration::ZERO, None);
    assert!(late.observe(&fatal_signal(AGENT, TARGET, 9, TS)), "late");
    // no deny run this round: no target, nothing is the round's
    let none = TelemetryProbe::for_tests(Duration::from_secs(60));
    none.open_round_for_tests(&make_nonce().unwrap(), AGENT, EXE, window(), None);
    assert!(!none.observe(&fatal_signal(AGENT, TARGET, 9, TS)));
    none.set_target_window_for_tests(0, u64::MAX);
    assert!(
        !none.observe(&fatal_signal(AGENT, 0, 9, TS)),
        "pid 0 is no target"
    );
    // a round with no agent pid: the kernel's own signal (pid 0) is not it
    let kernel = TelemetryProbe::for_tests(Duration::from_secs(60));
    kernel.open_round_for_tests(&make_nonce().unwrap(), 0, EXE, window(), Some(deny()));
    assert!(
        !kernel.observe(&fatal_signal(0, TARGET, 9, TS)),
        "no agent pid"
    );
    degradation::reset_for_tests();
}
