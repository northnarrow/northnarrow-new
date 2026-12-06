//! R003 — Process executed from `/var/tmp/`.
//!
//! Lab PR 166: the executable is the payload itself, so the response is
//! the tree, as for R001.

use nn_model::{Event, ResponseAction, Severity, Verdict};

use crate::decision::attack::{AttackRef, Tactic};
use crate::decision::{Rule, rules::build_verdict};

#[derive(Debug, Default)]
pub struct R003ExecFromVarTmp {
    /// Lot 369: the packaged `go`'s own build output, recorded Low.
    go: super::GoBuilds,
    /// Lot 2.8j: the context `ldd`'s trace of a staged file is taken in
    /// (dracut's: [`super::LddTrace`]).
    ldd: super::LddTrace,
}

impl R003ExecFromVarTmp {
    /// This rule with lot 346's identity of `go`'s build output (lot 369).
    pub fn with_go_builds(mut self, go: super::GoBuilds) -> Self {
        self.go = go;
        self
    }

    /// This rule taking `ldd`'s trace of a staged file in dracut's context
    /// (lot 2.8j; without it, never).
    pub fn with_ldd_trace(mut self, ldd: super::LddTrace) -> Self {
        self.ldd = ldd;
        self
    }
}

impl Rule for R003ExecFromVarTmp {
    fn id(&self) -> &'static str {
        "R003_ExecFromVarTmp"
    }
    fn name(&self) -> &'static str {
        "Exec from /var/tmp/"
    }
    fn category(&self) -> &'static str {
        "execution"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[AttackRef::new(Tactic::Execution, "T1059")];
        ATTACK
    }

    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let Event::ProcessSpawn { filename, exe, .. } = event else {
            return None;
        };
        // Lot 370 (05-3.3): a program the dynamic loader runs from it (the
        // review of #578: one it only lists, Low)
        if let Some((p, use_)) =
            crate::decision::rules::loader_staged(event, "/var/tmp/", &self.ldd)
        {
            if let Some(v) =
                crate::decision::rules::loader_listed_record(self, event, "/var/tmp/", &p, use_)
            {
                return Some(v);
            }
            return Some(build_verdict(
                self,
                event,
                ResponseAction::KillProcessTree,
                Severity::Medium,
                &format!(
                    "Process executed from /var/tmp/ through the dynamic loader ({p}) — \
                     persistent staging location"
                ),
            ));
        }
        // Review 61: the file the kernel executed, not the caller's string.
        // Lot 355: a file of a user's program image (an AppImage's) is the
        // image's, not staged in its mount point's directory.
        let filename = crate::decision::rules::staging_judged_path(exe, filename)?;
        if !filename.starts_with("/var/tmp/") {
            return None;
        }
        // lot 369: `go test`'s binary and `go run`'s program, by identity
        if self.go.runs(event, filename) {
            return Some(super::go_build_record(self, event, "/var/tmp/"));
        }
        Some(build_verdict(
            self,
            event,
            ResponseAction::KillProcessTree,
            Severity::Medium,
            "Process executed from /var/tmp/ — persistent staging location",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::rules::testutil::spawn;

    #[test]
    fn fires_on_var_tmp() {
        let v = R003ExecFromVarTmp::default()
            .evaluate(&spawn("loader", "/var/tmp/loader"))
            .expect("fires");
        assert_eq!(v.severity, Severity::Medium);
        assert_eq!(v.action, ResponseAction::KillProcessTree);
    }

    /// Lab PR 166: the payload's forked children die with it.
    #[test]
    fn r003_kills_the_process_tree() {
        let v = R003ExecFromVarTmp::default()
            .evaluate(&spawn("loader", "/var/tmp/loader"))
            .expect("fires");
        assert_eq!(v.action, ResponseAction::KillProcessTree);
    }

    #[test]
    fn ignores_plain_tmp_and_legit_paths() {
        // /tmp/ is R001's job; /usr/bin/ is fine.
        assert!(
            R003ExecFromVarTmp::default()
                .evaluate(&spawn("x", "/tmp/x"))
                .is_none()
        );
        assert!(
            R003ExecFromVarTmp::default()
                .evaluate(&spawn("ls", "/usr/bin/ls"))
                .is_none()
        );
    }

    /// Lot 2.8j: a tracker with the processes of the dracut cases (an empty
    /// `/proc`): each `(pid, exe, argv, start)` an exec of PID 1's fork.
    fn dracut_tracker(
        execs: &[(u32, &str, &[&str], u64)],
    ) -> (
        tempfile::TempDir,
        crate::posture::lineage::AuthSessionTracker<crate::posture::host::testing::IdTestHost>,
    ) {
        let proc = tempfile::TempDir::new().unwrap();
        let t = crate::posture::lineage::AuthSessionTracker::new(proc.path());
        for &(pid, exe, argv, start) in execs {
            exec_at(&t, pid, exe, argv, start, start + 1);
        }
        (proc, t)
    }

    /// The exec of `exe` at `ts` by `pid`, a fork of PID 1 started at
    /// `start` (a later exec of the same process: a later `ts`).
    fn exec_at(
        t: &crate::posture::lineage::AuthSessionTracker<crate::posture::host::testing::IdTestHost>,
        pid: u32,
        exe: &str,
        argv: &[&str],
        start: u64,
        ts: u64,
    ) {
        let e = Event::ProcessSpawn {
            pid,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "bash".into(),
            filename: exe.into(),
            timestamp_ns: ts,
            argv: argv.iter().map(|a| a.to_string()).collect(),
            parent_comm: String::new(),
            parent_start_ns: 0,
            start_ns: start,
            parent_is_kthread: false,
            exe: nn_model::ExeIdentity {
                path: exe.into(),
                flags: common::wire::exe::exe_flags::KNOWN,
                fork_parent: 1,
                fork_anchor: 1,
                ..Default::default()
            },
            argv_truncated: false,
            filename_truncated: false,
            stdio: Default::default(),
        };
        assert!(t.ingest_spawn_event(&e));
    }

    /// The loader's run on `file` as glibc's `ldd` runs it: forked by pid
    /// 699 (a subshell's subshell, which left no record), the kernel's
    /// anchor of its fork `anchor`, started at `start`, as `uid`; `env` the
    /// kernel's read of its environment at the exec (`exe_flags::LOADER_ENV_*`,
    /// 0: not read); the pump read nothing (the loader was gone in a
    /// millisecond).
    fn trace(pid: u32, file: &str, anchor: u32, start: u64, uid: u32, env: u32) -> Event {
        let mut e =
            crate::decision::rules::testutil::via_loader(&["/lib64/ld-linux-x86-64.so.2", file]);
        if let Event::ProcessSpawn {
            pid: p,
            ppid,
            uid: u,
            start_ns,
            timestamp_ns,
            exe,
            ..
        } = &mut e
        {
            (*p, *ppid, *u, *start_ns, *timestamp_ns) = (pid, 699, uid, start, start + 1);
            exe.fork_parent = 699;
            exe.fork_anchor = anchor;
            exe.flags |= env;
        }
        e
    }

    /// R003 as production wires it: the spawn rules built on the lineage
    /// `t` (no route of its may tell a trace; its host, whether a dracut
    /// staging directory is root's and 0700).
    fn r003_on(
        t: &crate::posture::lineage::AuthSessionTracker<crate::posture::host::testing::IdTestHost>,
        e: &Event,
    ) -> Option<Verdict> {
        rule_on(t, "R003_ExecFromVarTmp", e)
    }

    /// The rule `id` as production wires it (as [`r003_on`]).
    fn rule_on(
        t: &crate::posture::lineage::AuthSessionTracker<crate::posture::host::testing::IdTestHost>,
        id: &str,
        e: &Event,
    ) -> Option<Verdict> {
        type H = crate::posture::host::testing::IdTestHost;
        super::super::spawn_rules::<H>(
            std::sync::Arc::new(crate::config::comm_allowlist::CommAllowlist::<H>::default()),
            Some(t.clone()),
            Default::default(),
            None,
        )
        .into_iter()
        .find(|r| r.id() == id)
        .expect("wired")
        .evaluate(e)
    }

    /// `ldd`'s environment, as the kernel read it at the loader's exec.
    const TRACED: u32 = common::wire::exe::exe_flags::LOADER_ENV_READ
        | common::wire::exe::exe_flags::LOADER_ENV_TRACE;

    use crate::posture::host::testing::IdTestHost;

    /// dracut's staging directory of these tests (`mktemp -d`: root's, 0700
    /// once a test says so).
    const STAGING: &str = "/var/tmp/dracut.Ab12Cd";

    /// Named test (lot 2.8j, AlmaLinux 9 in COMBAT: `dracut-install -R`
    /// traces each file it staged with `ldd`, whose loader runs from a
    /// subshell's subshell; neither the loader's environment nor its parent
    /// could be read once it exited, and R003 asked a `KillProcessTree` —
    /// a live loader's would have failed the initramfs). The review of #690
    /// (F1): the trace is the kernel's read of the loader's environment at
    /// its exec, before its first instruction — recorded (Medium, glibc's
    /// trace of a staged program), never killed (fails on main:
    /// KillProcessTree; on 9dd1c456 the anchor of the fork told it).
    #[test]
    fn dracut_s_ldd_trace_is_told_by_the_kernel_s_read_of_its_environment() {
        const S: u64 = 1_000_000_000;
        let file = "/var/tmp/dracut.Ab12Cd/initramfs/usr/bin/arping";
        IdTestHost::set_dir_root_private(STAGING, true);
        let (_p, t) = dracut_tracker(&[(
            690,
            "/usr/bin/bash",
            &["/bin/bash", "/usr/bin/ldd", file],
            10 * S,
        )]);
        let e = trace(700, file, 690, 11 * S, 0, TRACED);
        assert!(t.ingest_spawn_event(&e));
        let v = r003_on(&t, &e).expect("recorded");
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::Log, Severity::Medium),
            "{}",
            v.reasoning
        );
    }

    /// The review of #690 (F1, its probes R1, R2 and R1u, named): no
    /// lineage tells a trace. A loader run from /var/tmp whose environment
    /// the kernel did not read as `ldd`'s is killed whatever runs above it:
    /// the system `ldd` shell as the anchor of its fork (the real one, a
    /// later exec of a process that forked the loader's forker while it ran
    /// python — R1, by root and by uid 1000 — or a later process at the
    /// anchor's pid, started before the loader's fork — R2), or as its
    /// parent; another `ldd` script, python running the system's, a shell's
    /// inline program, no anchor; and a direct exec from /var/tmp. The
    /// control: the same run by uid 1000 with no anchor. On 9dd1c456 R1,
    /// R1u and R2 were (Log, Medium).
    #[test]
    fn a_loader_exec_from_var_tmp_not_read_as_ldd_s_is_killed_whatever_its_lineage() {
        const S: u64 = 1_000_000_000;
        let file = "/var/tmp/payload";
        let (_p, t) = dracut_tracker(&[
            (
                690,
                "/usr/bin/bash",
                &["/bin/bash", "/usr/bin/ldd", file],
                10 * S,
            ),
            (
                691,
                "/usr/bin/bash",
                &["/bin/bash", "/tmp/ldd", file],
                10 * S,
            ),
            (
                692,
                "/usr/bin/python3",
                &["python3", "/usr/bin/ldd", file],
                10 * S,
            ),
            (693, "/usr/bin/bash", &["bash", "-c", "ldd x"], 10 * S),
        ]);
        let killed = |e: &Event, what: &str| {
            assert!(t.ingest_spawn_event(e));
            let v = r003_on(&t, e).expect("fires");
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::KillProcessTree, Severity::Medium),
                "{what}: {}",
                v.reasoning
            );
        };
        // the control: uid 1000, no anchor
        killed(&trace(706, file, 1, 12 * S, 1000, 0), "the control");
        for (pid, anchor, what) in [
            (701, 690, "the system ldd's shell, not read as a trace"),
            (702, 691, "another ldd script"),
            (703, 692, "python running ldd"),
            (704, 693, "a shell's inline program"),
            (705, 0, "no anchor"),
        ] {
            killed(&trace(pid, file, anchor, 11 * S, 0, 0), what);
        }
        // R1 (and R1u): the anchor ran python when it forked the
        // intermediate, then executed the system `ldd`; the intermediate
        // forks the loader after that
        exec_at(
            &t,
            696,
            "/usr/bin/python3",
            &["python3", "/home/u/x.py"],
            10 * S,
            10 * S + 1,
        );
        exec_at(
            &t,
            696,
            "/usr/bin/bash",
            &["/bin/bash", "/usr/bin/ldd", "/bin/true"],
            10 * S,
            11 * S,
        );
        killed(&trace(707, file, 696, 12 * S, 0, 0), "R1");
        killed(&trace(708, file, 696, 12 * S, 1000, 0), "R1u");
        // R2: the anchor's pid reused by the system `ldd` before the
        // loader's fork
        exec_at(
            &t,
            697,
            "/usr/bin/python3",
            &["python3", "/home/u/x.py"],
            5 * S,
            5 * S + 1,
        );
        exec_at(
            &t,
            697,
            "/usr/bin/bash",
            &["/bin/bash", "/usr/bin/ldd", "/bin/true"],
            9 * S,
            9 * S + 1,
        );
        killed(&trace(709, file, 697, 11 * S, 0, 0), "R2");
        // the system `ldd` shell as the loader's parent
        let mut by_parent = trace(710, file, 690, 11 * S, 0, 0);
        if let Event::ProcessSpawn { ppid, exe, .. } = &mut by_parent {
            *ppid = 690;
            exe.fork_parent = 690;
        }
        killed(&by_parent, "the ldd shell its parent");
        killed(
            &spawn("arping", "/var/tmp/dracut.Ab12Cd/initramfs/usr/bin/arping"),
            "direct",
        );
    }

    /// The review of #690 (F2, and the pump's read, named): what the kernel
    /// read in the loader's environment beside the trace variable — a
    /// preload, an auditing library, a library path, a debug option (ldd's
    /// `unused` injection), a relocation (`LD_WARN`, IFUNC resolvers run), a
    /// tracer — or an environment it could not read whole leaves no trace
    /// mode: killed. Nor does the exec pump's read of `/proc` alone
    /// (`LOADER_LISTS`), which the program the loader ran can have written
    /// first: on 9dd1c456 that was (Log, Medium) for any user.
    #[test]
    fn a_loader_s_environment_not_ldd_s_alone_is_no_trace() {
        use common::wire::exe::exe_flags::{
            LOADER_ENV_FOREIGN, LOADER_ENV_READ, LOADER_ENV_TRACE, LOADER_LISTS, LOADER_NO_AUDIT,
        };
        const S: u64 = 1_000_000_000;
        let file = "/var/tmp/dracut.Ab12Cd/initramfs/usr/bin/arping";
        // dracut's whole context but the environment (root, `ldd`'s command
        // line, a root-private staging tree): each kill below is the read's
        IdTestHost::set_dir_root_private(STAGING, true);
        let (_p, t) = dracut_tracker(&[(
            690,
            "/usr/bin/bash",
            &["/bin/bash", "/usr/bin/ldd", file],
            10 * S,
        )]);
        let control = trace(710, file, 690, 11 * S, 0, TRACED);
        assert!(t.ingest_spawn_event(&control));
        let v = r003_on(&t, &control).expect("recorded");
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::Log, Severity::Medium)
        );
        let foreign = common::loader_env::read_flags(
            [&b"LD_TRACE_LOADED_OBJECTS=1"[..], b"LD_PRELOAD=/tmp/x.so"],
            false,
        );
        assert_eq!(foreign, LOADER_ENV_READ | LOADER_ENV_FOREIGN);
        // ldd's own variables, then the coordinator's list (the review of
        // #690's re-check): each read the kernel's way, beside them
        let ldd: [&[u8]; 5] = [
            b"LD_TRACE_LOADED_OBJECTS=1",
            b"LD_WARN=",
            b"LD_BIND_NOW=",
            b"LD_LIBRARY_VERSION=",
            b"LD_VERBOSE=",
        ];
        assert_eq!(common::loader_env::read_flags(ldd, false), TRACED);
        let with = |extra: &[&'static [u8]]| {
            common::loader_env::read_flags(ldd.iter().copied().chain(extra.iter().copied()), false)
        };
        let mut pid = 720;
        for (extra, what) in [
            // `ldd -d`, `ldd -r`: the loader relocates (IFUNC resolvers run)
            (&[&b"LD_WARN=yes"[..]][..], "ldd -d: LD_WARN set"),
            (&[b"LD_WARN=yes", b"LD_BIND_NOW=yes"], "ldd -r"),
            (&[b"LD_BIND_NOW=1"], "LD_BIND_NOW set"),
            (&[b"LD_AUDIT=/var/tmp/a.so"], "LD_AUDIT"),
            (&[b"LD_PRELOAD=/var/tmp/p.so"], "LD_PRELOAD"),
            (&[b"LD_LIBRARY_PATH=/var/tmp"], "LD_LIBRARY_PATH"),
            // `ldd -u`, and the debug family
            (&[b"LD_DEBUG=unused"], "ldd -u: LD_DEBUG"),
            (&[b"LD_DEBUG_OUTPUT=/tmp/d"], "LD_DEBUG_OUTPUT"),
            (&[b"LD_PROFILE=libc.so.6"], "LD_PROFILE"),
            (&[b"LD_SHOW_AUXV=1"], "LD_SHOW_AUXV"),
        ] {
            let env = with(extra);
            assert_eq!(env, LOADER_ENV_READ | LOADER_ENV_FOREIGN, "{what}");
            pid += 1;
            let e = trace(pid, file, 690, 11 * S, 0, env);
            assert!(t.ingest_spawn_event(&e));
            let v = r003_on(&t, &e).expect("fires");
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::KillProcessTree, Severity::Medium),
                "{what}: {}",
                v.reasoning
            );
        }
        for (pid, env, what) in [
            (
                711,
                LOADER_ENV_READ | LOADER_ENV_TRACE | LOADER_ENV_FOREIGN,
                "trace and foreign",
            ),
            (712, foreign, "a preload"),
            (713, LOADER_ENV_READ, "read, no trace variable"),
            (714, LOADER_ENV_TRACE, "not read whole"),
            (715, LOADER_LISTS | LOADER_NO_AUDIT, "the pump's read alone"),
        ] {
            let e = trace(pid, file, 690, 11 * S, 0, env);
            assert!(t.ingest_spawn_event(&e));
            let v = r003_on(&t, &e).expect("fires");
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::KillProcessTree, Severity::Medium),
                "{what}: {}",
                v.reasoning
            );
        }
    }

    /// Named test (lot 2.8j, the coordinator's defence in depth after the
    /// review of #690): a clean trace, as the kernel read it, is taken only
    /// in dracut's context — root, `ldd`'s own command line (the loader and
    /// one file), the file in a dracut staging tree whose directory is
    /// root's and 0700 (dracut-ng's `dracut.dXXXXXX` too). Each condition
    /// missing alone is judged as a run: killed — a user's `ldd` (uid 1000),
    /// root's of a file outside a staging tree or named with a `.` in it, a
    /// staging directory 0755 or another account's, a loader option before
    /// the file (each of glibc's that loads or moves code: `--preload`,
    /// `--audit`, `--library-path`, `--inhibit-cache`, `--inhibit-rpath`,
    /// `--argv0`, `--glibc-hwcaps-prepend`, `--glibc-hwcaps-mask`), an
    /// argument after it, a command line the sensor cut. dracut's
    /// `--verify` run (no trace variable: it loads nothing) stays Low. On
    /// 01258a4b each was the trace's (Log, Medium).
    #[test]
    fn ldd_s_trace_is_taken_only_in_dracut_s_context() {
        use nn_model::{ResponseAction::*, Severity::*};
        const S: u64 = 1_000_000_000;
        let file = "/var/tmp/dracut.Ab12Cd/initramfs/usr/bin/arping";
        let ng = "/var/tmp/dracut.dWP9CVF/initramfs/usr/bin/mtr-packet";
        IdTestHost::set_dir_root_private(STAGING, true);
        IdTestHost::set_dir_root_private("/var/tmp/dracut.dWP9CVF", true);
        let (_p, t) = dracut_tracker(&[]);
        let mut pid = 800;
        let mut judged = |argv: &[&str], uid: u32, env: u32, cut: bool| {
            pid += 1;
            let mut e = trace(pid, argv[1], 1, 11 * S, uid, env);
            if let Event::ProcessSpawn {
                argv: a,
                argv_truncated,
                ..
            } = &mut e
            {
                *a = argv.iter().map(|s| s.to_string()).collect();
                *argv_truncated = cut;
            }
            assert!(t.ingest_spawn_event(&e));
            let v = r003_on(&t, &e).unwrap_or_else(|| panic!("fires: {argv:?}"));
            (v.action, v.severity, v.reasoning)
        };
        let ld = "/lib64/ld-linux-x86-64.so.2";
        // the context, each spelling of dracut's tree
        for f in [file, ng] {
            let (a, s, why) = judged(&[ld, f], 0, TRACED, false);
            assert_eq!((a, s), (Log, Medium), "{f}: {why}");
        }
        // dracut's `--verify` run before it: no trace variable, Low
        let (a, s, why) = judged(&[ld, "--verify", file], 0, LOADER_READ_NO_TRACE, false);
        assert_eq!((a, s), (Log, Low), "--verify: {why}");
        let killed = |(a, s, why): (ResponseAction, Severity, String), what: &str| {
            assert_eq!((a, s), (KillProcessTree, Medium), "{what}: {why}");
        };
        // the uid
        killed(judged(&[ld, file], 1000, TRACED, false), "uid 1000");
        killed(
            judged(&[ld, ng], 1000, TRACED, false),
            "uid 1000, dracut-ng",
        );
        // the file's place
        for (f, what) in [
            ("/var/tmp/payload", "no staging tree"),
            ("/var/tmp/dracut.Ab12Cd/payload", "beside the image's root"),
            (
                "/var/tmp/dracut.Ab12Cd/initramfs/./usr/bin/arping",
                "a name dracut never writes (`.`)",
            ),
            (
                "/var/tmp/dracut.Zz99Yy/initramfs/x",
                "a directory not 0700 root's",
            ),
        ] {
            killed(judged(&[ld, f], 0, TRACED, false), what);
        }
        IdTestHost::set_dir_root_private(STAGING, false);
        killed(judged(&[ld, file], 0, TRACED, false), "a 0755 staging dir");
        IdTestHost::set_dir_root_only(STAGING, false);
        killed(judged(&[ld, file], 0, TRACED, false), "a dir others write");
        IdTestHost::set_dir_root_private(STAGING, true);
        // the command line: options of the loader's, an argument after the
        // file, cut by the sensor
        let lib = "/var/tmp/dracut.Ab12Cd/initramfs/usr/lib64/libx.so";
        for argv in [
            &[ld, "--preload", lib, file][..],
            &[ld, "--audit", lib, file],
            &[ld, "--library-path", "/var/tmp", file],
            &[ld, "--inhibit-cache", file],
            &[ld, "--inhibit-rpath", "", file],
            &[ld, "--argv0", "arping", file],
            &[ld, "--glibc-hwcaps-prepend", "x86-64-v4", file],
            &[ld, "--glibc-hwcaps-mask", "x86-64-v2", file],
            &[ld, file, "-c", "1"],
        ] {
            killed(judged(argv, 0, TRACED, false), &argv.join(" "));
        }
        killed(judged(&[ld, file], 0, TRACED, true), "the command line cut");
        // the control, unchanged after the above
        let (a, s, why) = judged(&[ld, file], 0, TRACED, false);
        assert_eq!((a, s), (Log, Medium), "the control: {why}");
        // R001 as production wires it takes the same context under /tmp
        // (dracut's `tmpdir`), and only it (mutation round 6, G8)
        IdTestHost::set_dir_root_private("/tmp/dracut.Ab12Cd", true);
        let in_tmp = "/tmp/dracut.Ab12Cd/initramfs/usr/bin/arping";
        for (uid, want) in [(0, (Log, Medium)), (1000, (KillProcessTree, Medium))] {
            let e = trace(900 + uid, in_tmp, 1, 11 * S, uid, TRACED);
            assert!(t.ingest_spawn_event(&e));
            let v = rule_on(&t, "R001_ExecFromTmp", &e).expect("R001 fires");
            assert_eq!(
                (v.action, v.severity),
                want,
                "R001, uid {uid}: {}",
                v.reasoning
            );
        }
    }

    /// The kernel read the loader's environment whole and found no trace
    /// variable (`ldd`'s `--verify` run).
    const LOADER_READ_NO_TRACE: u32 = common::wire::exe::exe_flags::LOADER_ENV_READ;

    #[test]
    fn does_not_match_var_root_or_lookalikes() {
        assert!(
            R003ExecFromVarTmp::default()
                .evaluate(&spawn("x", "/var/tmpfoo/x"))
                .is_none()
        );
        assert!(
            R003ExecFromVarTmp::default()
                .evaluate(&spawn("x", "/var/log/syslog"))
                .is_none()
        );
    }
}
