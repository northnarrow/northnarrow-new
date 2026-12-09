//! The Linux host of the posture: the reads and clocks of nn-core's
//! [`PostureHost`] (Wave 4 restructure, R08a, lab PR 250), as the posture
//! code made them itself before — `std::fs` on the paths it builds (under
//! `/proc` and `/`, a fixture directory in tests and replays), the owner of
//! a container-storage directory (`st_uid`), and the clocks
//! (`clock_gettime(CLOCK_BOOTTIME)`, `clock_gettime(CLOCK_MONOTONIC)`,
//! `sysconf(_SC_CLK_TCK)`), with the same arguments. The host is the
//! chains' one ([`LinuxHost`], `chain_host_linux`): one type, the agent's.
//!
//! And what the posture consults in the agent's other modules
//! ([`PostureAgent`]): the trusted-installer window, the unlock capability
//! — the calls the triggers and the machine made, each until its lot moves
//! it below the posture (R04b). R08b (lab PR 251): the rule engine's shapes
//! and its per-rule policy left the trait, the engine being nn-core's with
//! the posture; R08c (lab PR 252): so did the ransomware and security-tool
//! judges, which the posture names itself.

/// Lot 357 (#563's §47.1, the coordinator's choice of 15/11): how long a
/// host file's identity is waited for, and its reader (one unanswered at
/// most four, a stalled one holding its slot). A path below a kernel view is read beneath the root the start
/// anchored (`kernel_roots`), at once; any other — a packaged program's
/// file the lineage's `ran_host_file` compares (FIM-005/-019 with
/// logrotate, cloud-init's shell, R011's hook), a script's directory — on a
/// helper thread: a FUSE over a system directory (`/usr/sbin`, `/usr/lib`:
/// not ones the mount guard covers) held the decision on it. Unanswered:
/// `None` — not the host's file, so nothing it would exempt is.
const HOST_FILE_DEADLINE: std::time::Duration = std::time::Duration::from_millis(200);
static HOST_FILE_READER: std::sync::LazyLock<crate::state_read::TimedReader> =
    std::sync::LazyLock::new(|| crate::state_read::TimedReader::new(HOST_FILE_DEADLINE, 4));

fn host_bounded<T: Send + 'static>(
    path: &Path,
    look: impl FnOnce(&Path) -> Option<T> + Send + 'static,
) -> Option<T> {
    if antitamper_bpf::kernel_roots::view_of(path).is_some() && !path.starts_with("/proc/1/root") {
        return look(path);
    }
    let p = path.to_path_buf();
    HOST_FILE_READER
        .run(&path.display().to_string(), move || look(&p))
        .ok()
        .flatten()
}

#[cfg(test)]
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use nn_core::posture::host::{PostureAgent, PostureHost};

use crate::anti_tamper::network_isolate::UnlockToken;
use crate::anti_tamper::trusted_installer::TrustedInstallerOverride;
use crate::chain_host_linux::LinuxHost;

impl PostureHost for LinuxHost {
    const PROC_ROOT: &'static str = "/proc";

    const HOST_ROOT: &'static str = "/";

    // Lot 353 (pre-alpha Phase 3, X6): the process table and the host's
    // view (`/proc/<pid>/…`, `/proc/1/root/…`) read beneath the `/proc` root
    // the agent's start anchored (`antitamper_bpf::kernel_roots`) — a mount
    // laid over `/proc` since is never walked; any other path as before.
    fn read<P: AsRef<Path>>(path: P) -> io::Result<Vec<u8>> {
        antitamper_bpf::kernel_roots::read_all(path)
    }

    fn read_link<P: AsRef<Path>>(path: P) -> io::Result<PathBuf> {
        antitamper_bpf::kernel_roots::read_link(path)
    }

    fn read_dir<P: AsRef<Path>>(path: P) -> io::Result<Vec<std::ffi::OsString>> {
        antitamper_bpf::kernel_roots::read_dir(path)
    }

    fn is_dir(path: &Path) -> bool {
        antitamper_bpf::kernel_roots::is_dir(path)
    }

    fn exists(path: &Path) -> bool {
        antitamper_bpf::kernel_roots::metadata(path).is_ok()
    }

    /// `lstat(2)`'s `st_uid`, for a directory only.
    fn dir_owner<P: AsRef<Path>>(path: P) -> Option<u32> {
        antitamper_bpf::kernel_roots::symlink_metadata(path)
            .ok()
            .filter(|m| m.is_dir())
            .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
    }

    /// Lot 369: `lstat(2)`'s `st_ino`, for a directory only (a cgroup's
    /// directory in cgroupfs: its cgroup v2 id), beneath the anchored views.
    fn dir_ino<P: AsRef<Path>>(path: P) -> Option<u64> {
        antitamper_bpf::kernel_roots::symlink_metadata(path)
            .ok()
            .filter(|m| m.is_dir())
            .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
    }

    /// `open(2)` with `O_PATH | O_CLOEXEC` and `fstat(2)` of that file:
    /// `/proc/<pid>/exe` opens the image the kernel executed (its magic
    /// link, no path walked in the process's mount namespace), a host path
    /// the file the agent sees there.
    /// Lot 357 (#563's §47.1): a host file's identity (not a view's)
    /// through [`host_bounded`].
    fn file_id<P: AsRef<Path>>(path: P) -> Option<(u64, u64)> {
        host_bounded(path.as_ref(), |p| {
            use std::os::unix::fs::MetadataExt;
            let file = antitamper_bpf::kernel_roots::open(p, libc::O_PATH).ok()?;
            let meta = file.metadata().ok()?;
            Some((meta.dev(), meta.ino()))
        })
    }

    fn dir_is_root_only<P: AsRef<Path>>(path: P) -> bool {
        host_bounded(path.as_ref(), |p| {
            use std::os::unix::fs::MetadataExt;
            antitamper_bpf::kernel_roots::metadata(p)
                .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
                .then_some(())
        })
        .is_some()
    }

    fn dir_is_root_private<P: AsRef<Path>>(path: P) -> bool {
        host_bounded(path.as_ref(), |p| {
            use std::os::unix::fs::MetadataExt;
            antitamper_bpf::kernel_roots::metadata(p)
                .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o077 == 0)
                .then_some(())
        })
        .is_some()
    }

    fn file_names_an_auditor<P: AsRef<Path>>(path: P) -> Option<bool> {
        host_bounded(path.as_ref(), |p| {
            use std::os::unix::fs::FileExt;
            let f = antitamper_bpf::kernel_roots::open(
                p,
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY,
            )
            .ok()?;
            // a regular file only: never a FIFO or a device the read blocks on
            if !f.metadata().ok()?.is_file() {
                return None;
            }
            crate::sensors::elf_audit::names_an_auditor(&mut |off, buf| f.read_at(buf, off))
        })
    }

    fn suspended_ns() -> u64 {
        let now = |clock| {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: a valid clock id and a timespec to fill.
            unsafe { libc::clock_gettime(clock, &mut ts) };
            ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
        };
        now(libc::CLOCK_BOOTTIME).saturating_sub(now(libc::CLOCK_MONOTONIC))
    }

    /// `sysconf(_SC_CLK_TCK)`, read once (10 ms when it answers nothing).
    fn clock_tick_ns() -> u64 {
        static TICK: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *TICK.get_or_init(|| {
            // SAFETY: sysconf has no preconditions.
            let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            if hz > 0 {
                1_000_000_000 / hz as u64
            } else {
                10_000_000
            }
        })
    }

    fn monotonic_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: a valid clock id and a timespec to fill.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }
}

impl PostureAgent for LinuxHost {
    type InstallerWindow = TrustedInstallerOverride;

    fn installer_window_open(window: &TrustedInstallerOverride) -> bool {
        window.is_window_open()
    }

    /// Minted only by `anti_tamper` (`AdminAuth`, once a signed unlock
    /// verified).
    type UnlockToken = UnlockToken;
}

/// What is Linux about the posture's host: a directory's owner from
/// `lstat`, the kernel's links, the three clocks. The posture's own tests
/// (nn-core's) run on a portable test host.
#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    /// Named test (lot 2.8j, the re-check 1 of #690, R1): the host's read
    /// of a file's auditing libraries, for dracut's trace exemption — a
    /// program naming one (`DT_AUDIT`, `DT_DEPAUDIT`) `Some(true)`, one
    /// naming none `Some(false)`, through a symbolic link as the loader
    /// follows it; a file that is not ELF, a directory, a FIFO (never
    /// blocked on) or a missing one `None`: no exemption.
    #[test]
    fn a_host_file_s_auditing_libraries_are_read_from_its_dynamic_section() {
        use crate::sensors::elf_audit::{
            DT_AUDIT, DT_DEPAUDIT,
            image::{build, dynamic},
        };
        // a program naming `audit` under its tag in its string table, or none
        let program = |audit: Option<(i64, &str)>| {
            let mut strings = vec![0u8];
            if let Some((_, name)) = audit {
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
            }
            // DT_STRTAB, DT_STRSZ
            let mut entries = vec![(5, 0x300), (10, strings.len() as u64)];
            if let Some((tag, _)) = audit {
                entries.push((tag, 1));
            }
            entries.push((0, 0));
            let d = dynamic(2, false, &entries);
            let size = 0x400 + d.len() as u64;
            build(
                2,
                false,
                &[
                    (1, 0, 0, size, size),
                    (2, 0x400, 0x400, d.len() as u64, d.len() as u64),
                ],
                &[(0x300, strings), (0x400, d)],
            )
        };
        let dir = tempfile::TempDir::new().unwrap();
        let put = |name: &str, bytes: &[u8]| {
            let p = dir.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };
        let audited = put("audited", &program(Some((DT_AUDIT, "/x/a.so"))));
        let depaudited = put("depaudited", &program(Some((DT_DEPAUDIT, "/x/a.so"))));
        let clean = put("clean", &program(None));
        let script = put("script", b"#!/bin/sh\nexit 0\n");
        symlink(&clean, dir.path().join("link")).unwrap();
        let fifo = dir.path().join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-terminated path, a mode.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(LinuxHost::file_names_an_auditor(&audited), Some(true));
        assert_eq!(LinuxHost::file_names_an_auditor(&depaudited), Some(true));
        assert_eq!(LinuxHost::file_names_an_auditor(&clean), Some(false));
        assert_eq!(
            LinuxHost::file_names_an_auditor(dir.path().join("link")),
            Some(false)
        );
        assert_eq!(LinuxHost::file_names_an_auditor(&script), None);
        assert_eq!(LinuxHost::file_names_an_auditor(dir.path()), None);
        assert_eq!(LinuxHost::file_names_an_auditor(&fifo), None);
        assert_eq!(
            LinuxHost::file_names_an_auditor(dir.path().join("gone")),
            None
        );
    }

    /// Lot 357 (#563's §47.1: `trusted_exe` and `ran_host_file` on the
    /// decision thread): under a FUSE that never answers over a system
    /// directory (`/usr/local/sbin` here, in the child's own namespaces), a
    /// host file's identity and directory check, and an image's trust,
    /// give up within their deadlines — `None`, not trusted — and the next
    /// ones at once; they used to hold the caller for as long as the mount
    /// stayed.
    #[test]
    fn host_file_checks_never_hold_the_decision_under_a_fuse() {
        // lot M16: its namespace child forks in a test process of its own
        if !crate::fuse_testing::alone() {
            return;
        }
        use nn_core::decision::rule_policy::ActorFacts as _;
        let dir = tempfile::TempDir::new().unwrap();
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("1")).unwrap();
        symlink("/usr/local/sbin/nn357-image", proc_root.join("1/exe")).unwrap();
        let rc = crate::fuse_testing::in_userns(|| {
            // SAFETY: alarm has no preconditions; a held check ends the child.
            unsafe { libc::alarm(30) };
            let target = Path::new("/usr/local/sbin");
            let Some(fuse) = crate::fuse_testing::smart_fuse_over(target, 0) else {
                return 99;
            };
            // the checks on a thread of their own: a check the FUSE holds
            // (its daemon read the request) cannot be killed, so the child
            // gives up on it at 10 s and aborts the connection instead
            let (tx, rx) = std::sync::mpsc::channel();
            let proc_root = proc_root.clone();
            std::thread::spawn(move || {
                let t = std::time::Instant::now();
                let id = LinuxHost::file_id(target.join("logrotate"));
                let root_only = LinuxHost::dir_is_root_only(target);
                let facts = crate::decision_host_linux::ProcFacts::new(&proc_root);
                let exe_ok = facts.trusted_exe(1).is_some();
                let first = t.elapsed();
                let t = std::time::Instant::now();
                let again = LinuxHost::file_id(target.join("logrotate")).is_some()
                    || facts.trusted_exe(1).is_some();
                let _ = tx.send((id.is_some(), root_only, exe_ok, first, again, t.elapsed()));
            });
            let answer = rx.recv_timeout(std::time::Duration::from_secs(10));
            drop(fuse);
            let Ok((id, root_only, exe_ok, first, again, second)) = answer else {
                eprintln!("a check held for 10 s");
                return 5;
            };
            // booleans only: no file identity or digest in the test's log
            eprintln!(
                "answered {id} {root_only} {exe_ok} in {first:?}; again {again} in {second:?}"
            );
            if id || root_only || exe_ok || again {
                return 2;
            }
            // 200 ms + 200 ms + 500 ms, then the slots held: at once
            if first > std::time::Duration::from_secs(3) {
                return 3;
            }
            if second > std::time::Duration::from_secs(2) {
                return 4;
            }
            0
        });
        if let Some(rc) = crate::fuse_testing::ran(rc) {
            assert_eq!(
                rc, 0,
                "a host file check held its caller (see the child's line)"
            );
        }
    }

    fn clock(id: libc::clockid_t) -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: a valid clock id and a timespec to fill.
        unsafe { libc::clock_gettime(id, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }

    /// A directory's owner is `lstat`'s: the test's uid for a directory it
    /// made; nothing for a file, a missing path, or a symlink to a
    /// directory (the final link is not followed).
    #[test]
    fn a_directory_is_owned_by_its_st_uid_and_a_link_to_one_by_nobody() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("storage");
        fs::create_dir(&dir).unwrap();
        fs::write(tmp.path().join("file"), b"x").unwrap();
        symlink(&dir, tmp.path().join("link")).unwrap();
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        assert_eq!(LinuxHost::dir_owner(&dir), Some(me));
        assert_eq!(LinuxHost::dir_owner(tmp.path().join("file")), None);
        assert_eq!(LinuxHost::dir_owner(tmp.path().join("absent")), None);
        assert_eq!(LinuxHost::dir_owner(tmp.path().join("link")), None);
        assert!(LinuxHost::is_dir(&dir) && LinuxHost::exists(&dir));
        assert!(!LinuxHost::is_dir(&tmp.path().join("file")));
    }

    /// The process table is `/proc`: this process's entry is there, and its
    /// `exe` link is what the kernel executed.
    #[test]
    fn the_process_table_is_proc() {
        assert_eq!(LinuxHost::PROC_ROOT, "/proc");
        assert_eq!(LinuxHost::HOST_ROOT, "/");
        let me = Path::new(LinuxHost::PROC_ROOT).join(std::process::id().to_string());
        assert!(LinuxHost::is_dir(&me));
        assert_eq!(
            LinuxHost::read_link(me.join("exe")).unwrap(),
            std::env::current_exe().unwrap()
        );
        let stat = LinuxHost::read_state(me.join("stat")).unwrap();
        assert!(
            stat.starts_with(&format!("{} (", std::process::id())),
            "{stat}"
        );
        assert!(LinuxHost::read(me.join("cmdline")).is_ok_and(|b| !b.is_empty()));
    }

    /// The final check of #495 (C1): a process's image is the file its
    /// `exe` opens — the kernel's link, not a path: this test's own binary
    /// is `current_exe`'s file, a copy of it another; a child running a
    /// copied `sleep` keeps that file's identity after another file is
    /// renamed over its path (an upgrade), which the path then no longer
    /// names; a missing path has none. Lot 288: the child's link is read
    /// once its exec has replaced its image ([`exec_done`]).
    #[test]
    fn a_process_s_image_is_the_file_its_exe_opens() {
        let me = Path::new(LinuxHost::PROC_ROOT).join(std::process::id().to_string());
        let own = LinuxHost::file_id(me.join("exe"));
        assert!(own.is_some());
        assert_eq!(own, LinuxHost::file_id(std::env::current_exe().unwrap()));
        let tmp = tempfile::TempDir::new().unwrap();
        let sleep = tmp.path().join("sleep");
        fs::copy("/bin/sleep", &sleep).unwrap();
        assert_ne!(LinuxHost::file_id(&sleep), own);
        assert_eq!(LinuxHost::file_id(tmp.path().join("absent")), None);
        // the device counts: `/proc`'s and `/sys`'s roots are each inode 1
        // of their own file system
        let (proc_root, sys_root) = (LinuxHost::file_id("/proc"), LinuxHost::file_id("/sys"));
        assert!(proc_root.is_some() && sys_root.is_some());
        assert_ne!(proc_root, sys_root);
        // another test's fork may hold the copy's write descriptor until
        // its exec (the parallel harness): `ETXTBSY` for a moment
        let mut child = (0..200)
            .find_map(
                |_| match std::process::Command::new(&sleep).arg("30").spawn() {
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        None
                    }
                    other => Some(other.unwrap()),
                },
            )
            .expect("the copy of sleep runs");
        let exe = Path::new(LinuxHost::PROC_ROOT)
            .join(child.id().to_string())
            .join("exe");
        let started = LinuxHost::file_id(&sleep);
        let running = exec_done(&exe, started, EXEC_DONE_WITHIN);
        let upgrade = tmp.path().join("sleep.new");
        fs::copy("/bin/sleep", &upgrade).unwrap();
        fs::rename(&upgrade, &sleep).unwrap();
        let after = LinuxHost::file_id(&exe);
        let path_now = LinuxHost::file_id(&sleep);
        // lot M13: a reading that differs says what the child and its link
        // were then (twice in CI: `None` for the image), before the kill
        let seen =
            (running != started || after != started).then(|| exe_diagnosis(&mut child, &exe));
        child.kill().unwrap();
        child.wait().unwrap();
        let why = || {
            format!(
                "started {started:?} running {running:?} after {after:?} path now {path_now:?} \
                 own {own:?}; {}",
                seen.as_deref().unwrap_or("-")
            )
        };
        assert!(started.is_some(), "{}", why());
        assert_eq!(running, started, "{}", why());
        assert_eq!(after, started, "{}", why());
        assert_ne!(path_now, started, "{}", why());
    }

    /// Lot M13: what a child and its `/proc/<pid>/exe` are now, for a
    /// failure's message — its wait status, its state in `stat`, the link
    /// read and opened (each error with its errno).
    fn exe_diagnosis(child: &mut std::process::Child, exe: &Path) -> String {
        let status = match child.try_wait() {
            Ok(Some(st)) => format!("ended: {st:?}"),
            Ok(None) => "running".to_string(),
            Err(e) => format!("wait: {e}"),
        };
        let dir = exe.parent().unwrap();
        let state = fs::read_to_string(dir.join("stat"))
            .ok()
            .and_then(|s| {
                s.rsplit_once(") ")
                    .and_then(|(_, rest)| rest.split(' ').next().map(str::to_string))
            })
            .unwrap_or_else(|| "unreadable".to_string());
        let link = fs::read_link(exe)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|e| format!("error {e}"));
        let opened = match antitamper_bpf::kernel_roots::open(exe, libc::O_PATH) {
            Ok(f) => format!("opened, {:?}", f.metadata().map(|m| m.file_type())),
            Err(e) => format!("error {e}"),
        };
        format!("child {status}, state {state}, link {link}, open {opened}")
    }

    /// Lot 288: what `exe` (a child's `/proc/<pid>/exe`) opens once the
    /// child's exec has replaced its image — `want` as soon as it does, the
    /// last reading after `within` otherwise (and the caller's
    /// assertion fails on it). `spawn` returns when the kernel wakes the
    /// parent of a `vfork` child (glibc's `posix_spawn`, `CLONE_VFORK`): in
    /// `exec_mmap`, before the child's `mm` is the new image's. Until then
    /// the link names the parent's image (the shared `mm`: this test
    /// binary), or no file: what the test read under the parallel harness
    /// (lot 275's test failed in CI and in lot 283c's gates, and passed
    /// when re-run).
    fn exec_done(
        exe: &Path,
        want: Option<(u64, u64)>,
        within: std::time::Duration,
    ) -> Option<(u64, u64)> {
        let until = std::time::Instant::now() + within;
        loop {
            let now = LinuxHost::file_id(exe);
            if now == want || std::time::Instant::now() >= until {
                return now;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Lot 288: how long a spawned child's exec may take to replace its
    /// image (a loaded host, the parallel harness): far longer than it ever
    /// does, bounded so a wrong `exe` still fails the test.
    const EXEC_DONE_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

    /// Lot 310 (the review of #539, finding 5): the start's scan keeps the
    /// image of a process older than the agent, by its identity (the device
    /// in the kernel's form), when its directory is root's only — a system
    /// `sleep` — and not a copy in a user's directory; a directory test
    /// that is root's only.
    #[test]
    fn the_start_s_scan_keeps_an_image_no_user_could_unlink() {
        use nn_core::posture::lineage::{AsOf, AuthSessionTracker};
        use std::os::unix::fs::MetadataExt;
        assert!(LinuxHost::dir_is_root_only("/usr/bin"));
        let tmp = tempfile::TempDir::new().unwrap();
        assert!(!LinuxHost::dir_is_root_only(tmp.path()));
        let copy = tmp.path().join("sleep");
        fs::copy("/bin/sleep", &copy).unwrap();
        let spawn = |exe: &Path| {
            (0..200)
                .find_map(
                    |_| match std::process::Command::new(exe).arg("30").spawn() {
                        Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                            None
                        }
                        other => Some(other.unwrap()),
                    },
                )
                .expect("sleep runs")
        };
        let system = std::fs::canonicalize("/bin/sleep").unwrap();
        let mut sys = spawn(&system);
        let mut own = spawn(&copy);
        let root = Path::new(LinuxHost::PROC_ROOT);
        exec_done(
            &root.join(sys.id().to_string()).join("exe"),
            LinuxHost::file_id(&system),
            EXEC_DONE_WITHIN,
        );
        exec_done(
            &root.join(own.id().to_string()).join("exe"),
            LinuxHost::file_id(&copy),
            EXEC_DONE_WITHIN,
        );
        let t = AuthSessionTracker::<LinuxHost>::new(root);
        assert!(t.seed_from_proc() > 0);
        let m = fs::metadata(&system).unwrap();
        let want = (common::wire::exe::kernel_dev(m.dev()), m.ino());
        let (sys_image, own_image) = (
            t.exec_image(sys.id(), AsOf::Now),
            t.exec_image(own.id(), AsOf::Now),
        );
        sys.kill().unwrap();
        own.kill().unwrap();
        let _ = (sys.wait(), own.wait());
        // the re-check of #539 (N6): only in PID 1's mount namespace — which
        // a user's test cannot read (`/proc/1/ns/mnt`): not known, so none
        let init_ns = fs::read_link("/proc/1/ns/mnt").ok();
        let in_init = init_ns.is_some()
            && init_ns == fs::read_link(format!("/proc/{}/ns/mnt", std::process::id())).ok();
        assert_eq!(
            sys_image,
            in_init.then_some(want),
            "init namespace: {in_init}"
        );
        assert_eq!(own_image, None);
    }

    /// Lot 288: [`exec_done`] waits for the exec only — a link that never
    /// opens the file wanted is returned as it is, after the bound.
    #[test]
    fn exec_done_returns_what_the_link_opens_and_never_another_file() {
        let me = Path::new(LinuxHost::PROC_ROOT)
            .join(std::process::id().to_string())
            .join("exe");
        let own = LinuxHost::file_id(&me);
        assert!(own.is_some());
        let within = std::time::Duration::from_millis(300);
        let at = std::time::Instant::now();
        assert_eq!(exec_done(&me, own, within), own);
        assert!(at.elapsed() < within);
        let tmp = tempfile::TempDir::new().unwrap();
        fs::write(tmp.path().join("other"), b"x").unwrap();
        let other = LinuxHost::file_id(tmp.path().join("other"));
        assert!(other.is_some() && other != own);
        let at = std::time::Instant::now();
        assert_eq!(exec_done(&me, other, within), own);
        assert!(at.elapsed() >= within);
    }

    /// The clocks are the kernel's: the monotonic one between two readings
    /// of `CLOCK_MONOTONIC`, the suspended time the boot clock's lead over
    /// it (within a millisecond: two readings apart), the tick
    /// `sysconf(_SC_CLK_TCK)`'s.
    #[test]
    fn the_clocks_are_the_kernels() {
        let before = clock(libc::CLOCK_MONOTONIC);
        let now = LinuxHost::monotonic_ns();
        let after = clock(libc::CLOCK_MONOTONIC);
        assert!(
            before <= now && now <= after,
            "{before} <= {now} <= {after}"
        );
        let lead = clock(libc::CLOCK_BOOTTIME).saturating_sub(clock(libc::CLOCK_MONOTONIC));
        let suspended = LinuxHost::suspended_ns();
        assert!(suspended.abs_diff(lead) < 1_000_000, "{suspended} ~ {lead}");
        // SAFETY: sysconf has no preconditions.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        assert_eq!(LinuxHost::clock_tick_ns(), 1_000_000_000 / hz);
    }
}
