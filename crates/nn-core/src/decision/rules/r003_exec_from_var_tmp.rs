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
    /// The review of #578 (P3): the system's `ldd` running the loader.
    listing: super::LoaderListing,
}

impl R003ExecFromVarTmp {
    /// This rule with lot 346's identity of `go`'s build output (lot 369).
    pub fn with_go_builds(mut self, go: super::GoBuilds) -> Self {
        self.go = go;
        self
    }

    /// This rule with the lineage's identity of `ldd` (the review of #578).
    pub fn with_loader_listing(mut self, listing: super::LoaderListing) -> Self {
        self.listing = listing;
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
        let listing = self.listing.lists(event);
        if let Some((p, use_)) = crate::decision::rules::loader_staged(event, "/var/tmp/", listing)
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
        crate::posture::lineage::AuthSessionTracker<crate::posture::host::testing::TestHost>,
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
        t: &crate::posture::lineage::AuthSessionTracker<crate::posture::host::testing::TestHost>,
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

    /// The loader's trace of `file` as glibc's `ldd` runs it: forked by
    /// pid 699 (a subshell's subshell, which left no record), the kernel's
    /// anchor of its fork `anchor`, started at `start`; the pump read no
    /// environment (the loader was gone in a millisecond).
    fn trace(pid: u32, file: &str, anchor: u32, start: u64) -> Event {
        let mut e =
            crate::decision::rules::testutil::via_loader(&["/lib64/ld-linux-x86-64.so.2", file]);
        if let Event::ProcessSpawn {
            pid: p,
            ppid,
            uid,
            start_ns,
            timestamp_ns,
            exe,
            ..
        } = &mut e
        {
            (*p, *ppid, *uid, *start_ns, *timestamp_ns) = (pid, 699, 0, start, start + 1);
            exe.fork_parent = 699;
            exe.fork_anchor = anchor;
        }
        e
    }

    /// Named test (lot 2.8j, AlmaLinux 9 in COMBAT: `dracut-install -R`
    /// traces each file it staged with `ldd`, whose loader runs from a
    /// subshell's subshell; neither the loader's environment nor its parent
    /// could be read once it exited, and R003 asked a `KillProcessTree` —
    /// a live loader's would have failed the initramfs). The kernel's anchor
    /// of the loader's fork, the `ldd` script's shell, tells the trace:
    /// recorded (Medium, glibc's trace of a staged program), never killed
    /// (fails on main: KillProcessTree).
    #[test]
    fn dracut_s_ldd_trace_is_told_by_the_anchor_of_its_fork() {
        const S: u64 = 1_000_000_000;
        let file = "/var/tmp/dracut.Ab12Cd/initramfs/usr/bin/arping";
        let (_p, t) = dracut_tracker(&[(
            690,
            "/usr/bin/bash",
            &["/bin/bash", "/usr/bin/ldd", file],
            10 * S,
        )]);
        let e = trace(700, file, 690, 11 * S);
        assert!(t.ingest_spawn_event(&e));
        let r = R003ExecFromVarTmp::default()
            .with_loader_listing(crate::decision::rules::LoaderListing::of(t.clone()));
        let v = r.evaluate(&e).expect("recorded");
        assert_eq!(
            (v.action, v.severity),
            (ResponseAction::Log, Severity::Medium),
            "{}",
            v.reasoning
        );
    }

    /// Lot 2.8j (named): an exec through the loader from /var/tmp that is
    /// not the system `ldd`'s trace keeps R003's kill — anchored at a shell
    /// running another `ldd` script, at python running the system's, at a
    /// shell's inline program, a later process at the anchor's pid, no
    /// anchor at all, an anchor that became the `ldd` shell only after the
    /// fork; and a direct exec from /var/tmp.
    #[test]
    fn a_loader_exec_from_var_tmp_anchored_anywhere_else_is_killed() {
        const S: u64 = 1_000_000_000;
        let file = "/var/tmp/dracut.Ab12Cd/initramfs/usr/bin/arping";
        let (_p, t) = dracut_tracker(&[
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
            (
                694,
                "/usr/bin/bash",
                &["/bin/bash", "/usr/bin/ldd", file],
                20 * S,
            ),
        ]);
        let r = R003ExecFromVarTmp::default()
            .with_loader_listing(crate::decision::rules::LoaderListing::of(t.clone()));
        for (pid, anchor, what) in [
            (701, 691, "another ldd script"),
            (702, 692, "python running ldd"),
            (703, 693, "a shell's inline program"),
            (704, 694, "a later process at the anchor's pid"),
            (705, 0, "no anchor"),
        ] {
            let e = trace(pid, file, anchor, 11 * S);
            assert!(t.ingest_spawn_event(&e));
            let v = r.evaluate(&e).expect("fires");
            assert_eq!(
                (v.action, v.severity),
                (ResponseAction::KillProcessTree, Severity::Medium),
                "{what}: {}",
                v.reasoning
            );
        }
        // python at the fork, executed into an `ldd` shell before the
        // loader's exec: the fork runs python's image, not the script's
        exec_at(
            &t,
            695,
            "/usr/bin/python3",
            &["python3", "x.py"],
            10 * S,
            10 * S + 1,
        );
        let ldd: &[&str] = &["/bin/bash", "/usr/bin/ldd", file];
        exec_at(&t, 695, "/usr/bin/bash", ldd, 10 * S, 11 * S + S / 2);
        let mut e = trace(706, file, 695, 11 * S);
        if let Event::ProcessSpawn { timestamp_ns, .. } = &mut e {
            *timestamp_ns = 12 * S;
        }
        assert!(t.ingest_spawn_event(&e));
        let v = r.evaluate(&e).expect("fires");
        assert_eq!(v.action, ResponseAction::KillProcessTree, "{}", v.reasoning);
        let v = r
            .evaluate(&spawn(
                "arping",
                "/var/tmp/dracut.Ab12Cd/initramfs/usr/bin/arping",
            ))
            .expect("fires");
        assert_eq!(v.action, ResponseAction::KillProcessTree);
    }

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
