//! What the posture needs from the host it runs on (Wave 4 restructure,
//! R08a, lab PR 250).
//!
//! The posture judges a process by what the kernel says about it. Its
//! lineage reads the process table for the hops the spawn cache does not
//! hold (`exe`, `status`, `cmdline`), places a process by its login uid,
//! terminal and cgroup (`loginuid`, `stat`, `cgroup`), checks a cached
//! exec against the process its pid names now (the start `stat` shows, in
//! clock ticks of the boot clock, against the monotonic clock of the
//! events, less the time the host spent suspended), finds a container's
//! mount namespace and root overlay (`ns/mnt`, `mountinfo`), and reads the
//! host's subordinate-id ranges, its accounts and the owners of container
//! storage; the stack exemption reads the watchdog's pidfile, its `exe`
//! and its start. Those reads and the clocks are here, as a trait the host
//! implements (the agent: `LinuxHost`, in its `posture_host_linux` module,
//! where `/proc`, `st_uid`, `clock_gettime` and `sysconf` are). Each is
//! the call the posture code made itself before R08a — lab PR 250 moved
//! the calls, not their arguments: the posture builds the paths (under the
//! process table's root and the host's, a fixture directory in tests and
//! replays) and the host reads them.
//!
//! The host is a type parameter of the posture's types (as
//! `nn_evidence::chain_host::ChainHost` is of the chains' and
//! [`crate::content_host::ContentHost`] of the content's): static
//! functions, no state, no global, nothing to register. The file reads
//! take their path as `std::fs` does (`impl AsRef<Path>`), so each call
//! passes what it passed before.

use std::fmt::Debug;
use std::io;
use std::path::{Path, PathBuf};

/// Lot 311 (third bug hunt, F4 and N6): a kernel state file's bytes as
/// text, what is not UTF-8 replaced by U+FFFD. A process names itself —
/// its `comm` (`prctl(PR_SET_NAME)`, the name of the file it executed) is
/// in its `stat` and `status` byte for byte — and a mount's source or a
/// cgroup's name is its creator's: a strict decode refused the whole file,
/// and the reader took the refusal for "no such process". The fields read
/// from these files are ASCII and come out as the kernel wrote them; a
/// replaced byte never makes a name an ASCII one another process may hold.
pub fn state_text(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// The host's reads and clocks the posture uses. A unit type: the posture's
/// types hold it as a parameter only (hence `Copy`, `Default`, `Debug`).
pub trait PostureHost: Copy + Default + Debug + Send + Sync + 'static {
    /// The process table's root: `/proc`.
    const PROC_ROOT: &'static str;

    /// The root of the host's files (its accounts, its container storage):
    /// `/`.
    const HOST_ROOT: &'static str;

    /// `path` read as text: an entry of the process table, an account
    /// file, the watchdog's pidfile. Lot 311 (N6, F4): read as bytes
    /// ([`Self::read`]) and made text by [`state_text`] — what is not UTF-8
    /// replaced, never an error: a process names itself, and a strict read
    /// of its `stat` or `status` blinded every reader of it (the start's
    /// scan skipped it, the sweep marked it gone while it ran). Provided,
    /// one conversion for every host; there is no strict text read.
    fn read_state<P: AsRef<Path>>(path: P) -> io::Result<String> {
        Self::read(path).map(state_text)
    }

    /// `path` read as bytes (a process's `cmdline`).
    fn read<P: AsRef<Path>>(path: P) -> io::Result<Vec<u8>>;

    /// The target of the link at `path`, as the host resolves it (a
    /// process's `exe`, its `ns/mnt`).
    fn read_link<P: AsRef<Path>>(path: P) -> io::Result<PathBuf>;

    /// The names of the entries of the directory at `path` (the process
    /// table, R08b: the security-tool detector's scan of it). Lot 353: names,
    /// so the agent's host reads them beneath the `/proc` root its start
    /// anchored (`antitamper_bpf::kernel_roots`).
    fn read_dir<P: AsRef<Path>>(path: P) -> io::Result<Vec<std::ffi::OsString>>;

    /// `path` is a directory (a process's entry in the process table).
    fn is_dir(path: &Path) -> bool;

    /// `path` exists.
    fn exists(path: &Path) -> bool;

    /// The owner (uid) of the directory at `path`, its final symlink not
    /// followed; `None` when it is not a directory or cannot be read.
    fn dir_owner<P: AsRef<Path>>(path: P) -> Option<u32>;

    /// The device and inode of the file `path` names, opened as a file
    /// (`O_PATH`, `fstat(2)`): a process's `exe` (the kernel's link to the
    /// image it executed) or a file of the host; `None` when it cannot be
    /// opened (the final check of #495, C1).
    fn file_id<P: AsRef<Path>>(path: P) -> Option<(u64, u64)>;

    /// Lot 369: the inode number of the directory `path` names, its final
    /// symlink not followed (a cgroup's directory: its cgroup v2 id);
    /// `None` when it is not a directory or cannot be read. The portable
    /// hosts know none.
    fn dir_ino<P: AsRef<Path>>(_path: P) -> Option<u64> {
        None
    }

    /// Lot 310: the directory `path` names (followed) is root's and
    /// writable by no one else — no user can unlink a file in it. `false`
    /// when it cannot be read; the portable hosts know no owners.
    fn dir_is_root_only<P: AsRef<Path>>(_path: P) -> bool {
        false
    }

    /// Lot 2.8j (the review of #690, F4b): the directory `path` names
    /// (followed) is root's and open to no one else — no bit for its group
    /// or the others (`mktemp -d`'s 0700): no user can even reach a file in
    /// it. `false` when it cannot be read; the portable hosts know no
    /// owners.
    fn dir_is_root_private<P: AsRef<Path>>(_path: P) -> bool {
        false
    }

    /// Lot 2.8j (the re-check 1 of #690, R1): the regular file `path` names
    /// (followed) is an ELF file whose dynamic section names a library for
    /// auditing (`Some(true)`: `DT_AUDIT`, `DT_DEPAUDIT` — glibc's loader
    /// loads and runs it even in its list and trace modes) or none
    /// (`Some(false)`); `None` when it cannot be read or parsed as the
    /// loader reads it. The portable hosts read nothing.
    fn file_names_an_auditor<P: AsRef<Path>>(_path: P) -> Option<bool> {
        None
    }

    /// The time the host has spent suspended so far, ns: the boot clock
    /// less the monotonic clock (`CLOCK_BOOTTIME` − `CLOCK_MONOTONIC`).
    fn suspended_ns() -> u64;

    /// Nanoseconds per clock tick of the process table's start times.
    fn clock_tick_ns() -> u64;

    /// The monotonic clock now, ns (`CLOCK_MONOTONIC`): the clock of the
    /// kernel's event timestamps.
    fn monotonic_ns() -> u64;
}

/// What the posture's triggers and machine consult in the agent's other
/// modules (R08a, lab PR 250), each until the lot that moves it below the
/// posture: the trusted-installer window (`anti_tamper`; R04b splits it)
/// and the capability a verified signed unlock mints (`anti_tamper`; R04b).
/// The agent's `LinuxHost` implements it with the calls the posture made.
///
/// R08b (lab PR 251): the rule engine is nn-core's, so the triggers call
/// the shapes they share with its rules (NN-L-FIM-024's bait tamper,
/// NN-L-EPG-001/002's event, R020's reverse shell, the staging directories)
/// and the machine reads the engine's per-rule policy themselves; the trait
/// lost that half. R08c (lab PR 252): the ransomware tracker and the
/// security-tool detector, nn-core's since R08b and generic over the
/// decision host, are named by the machine and the triggers themselves,
/// which take that host ([`crate::decision::host::DecisionHost`], on top of
/// this trait); the trait lost the two judges.
pub trait PostureAgent: PostureHost {
    /// The trusted-installer window (lab PR 162).
    type InstallerWindow: Send + Sync + 'static;

    /// The window is open now.
    fn installer_window_open(window: &Self::InstallerWindow) -> bool;

    /// The capability a verified signed unlock mints: the machine hands it
    /// to its release hook (lab PR 217), it never makes one.
    type UnlockToken: Send + 'static;
}

/// The posture's own tests: a portable host. Its files are the machine's
/// (`std::fs`: a fixture directory stands for the process table, or the
/// test's own `/proc`); a directory is owned by [`testing::TEST_OWNER`];
/// it is never suspended, its clock ticks 100 times a second, and its
/// monotonic clock reads an hour of uptime when the tests begin. What is
/// Linux about the agent's host (`lstat`'s owner, the kernel's clocks) is
/// tested with that host, in the agent (`posture_host_linux`).
#[cfg(test)]
pub(crate) mod testing {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::LazyLock;
    use std::time::Instant;

    use super::{PostureAgent, PostureHost};

    /// The owner of every directory on the test host: the fixtures' user,
    /// not root (a package manager a user runs is not root's transaction).
    pub(crate) const TEST_OWNER: u32 = 1000;

    /// The host's uptime when the tests begin: an hour.
    const UPTIME_AT_START_NS: u64 = 3_600 * 1_000_000_000;

    /// When the tests began.
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);

    /// The test host's trusted-installer window: open or not, and (lot
    /// 278) the grant it names while open — `bool` converts to a window
    /// with no grant.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub(crate) struct TestWindow {
        pub(crate) open: bool,
        pub(crate) grant: Option<crate::anti_tamper::trusted_installer::WindowGrant>,
    }

    impl From<bool> for TestWindow {
        fn from(open: bool) -> Self {
            Self { open, grant: None }
        }
    }

    /// Plain `std`, every directory [`TEST_OWNER`]'s, the clocks above.
    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct TestHost;

    impl PostureHost for TestHost {
        const PROC_ROOT: &'static str = "/proc";

        const HOST_ROOT: &'static str = "/";

        fn read<P: AsRef<Path>>(path: P) -> io::Result<Vec<u8>> {
            std::fs::read(path)
        }

        fn read_link<P: AsRef<Path>>(path: P) -> io::Result<PathBuf> {
            std::fs::read_link(path)
        }

        fn read_dir<P: AsRef<Path>>(path: P) -> io::Result<Vec<std::ffi::OsString>> {
            std::fs::read_dir(path)?
                .map(|e| e.map(|e| e.file_name()))
                .collect()
        }

        fn is_dir(path: &Path) -> bool {
            path.is_dir()
        }

        fn exists(path: &Path) -> bool {
            path.exists()
        }

        fn dir_owner<P: AsRef<Path>>(path: P) -> Option<u32> {
            std::fs::symlink_metadata(path)
                .ok()
                .filter(|m| m.is_dir())
                .map(|_| TEST_OWNER)
        }

        /// Lot 369: a directory's stand-in inode number — the portable
        /// host has none: a hash of its path (FNV-1a), stable for a test.
        fn dir_ino<P: AsRef<Path>>(path: P) -> Option<u64> {
            let path = path.as_ref();
            std::fs::symlink_metadata(path)
                .ok()
                .filter(|m| m.is_dir())
                .map(|_| {
                    path.to_string_lossy()
                        .bytes()
                        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
                            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
                        })
                })
        }

        /// No file's identity on the portable host (a device and an inode
        /// are an OS's): no image is the host's file. The Linux semantics are
        /// tested with the agent's host (`posture_host_linux`, and the DNS
        /// response pump's resolver test).
        fn file_id<P: AsRef<Path>>(_path: P) -> Option<(u64, u64)> {
            None
        }

        fn suspended_ns() -> u64 {
            0
        }

        fn clock_tick_ns() -> u64 {
            10_000_000
        }

        fn monotonic_ns() -> u64 {
            UPTIME_AT_START_NS + START.elapsed().as_nanos() as u64
        }
    }

    /// Lot 340: [`TestHost`] whose files have the identities a test gives
    /// them ([`IdTestHost::set_file_id`], this thread's): a packaged
    /// program's device and inode, which the portable host knows none of.
    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct IdTestHost;

    thread_local! {
        static FILE_IDS: std::cell::RefCell<std::collections::HashMap<PathBuf, (u64, u64)>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }

    thread_local! {
        static ROOT_ONLY_DIRS: std::cell::RefCell<std::collections::HashSet<PathBuf>> =
            std::cell::RefCell::new(std::collections::HashSet::new());
        static ROOT_PRIVATE_DIRS: std::cell::RefCell<std::collections::HashSet<PathBuf>> =
            std::cell::RefCell::new(std::collections::HashSet::new());
        static AUDITORS: std::cell::RefCell<std::collections::HashMap<PathBuf, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }

    impl IdTestHost {
        /// Lot 348: the directory `path` is root's and writable by no one
        /// else (`true`), or not (this thread's).
        pub(crate) fn set_dir_root_only(path: impl AsRef<Path>, root_only: bool) {
            ROOT_ONLY_DIRS.with(|m| {
                let mut m = m.borrow_mut();
                if root_only {
                    m.insert(path.as_ref().to_path_buf());
                } else {
                    m.remove(path.as_ref());
                }
            });
        }

        /// Lot 2.8j (the re-check 1 of #690, R1): what the file `path`'s
        /// dynamic section says of auditing libraries (`Some`), or that it
        /// cannot be read (`None`) — this thread's.
        pub(crate) fn set_file_names_an_auditor(path: impl AsRef<Path>, names: Option<bool>) {
            AUDITORS.with(|m| {
                let mut m = m.borrow_mut();
                match names {
                    Some(n) => m.insert(path.as_ref().to_path_buf(), n),
                    None => m.remove(path.as_ref()),
                };
            });
        }

        /// Lot 2.8j: the directory `path` is root's and open to no one
        /// else (`true`: 0700, and root-only too), or not (this thread's).
        pub(crate) fn set_dir_root_private(path: impl AsRef<Path>, private: bool) {
            ROOT_PRIVATE_DIRS.with(|m| {
                let mut m = m.borrow_mut();
                if private {
                    m.insert(path.as_ref().to_path_buf());
                } else {
                    m.remove(path.as_ref());
                }
            });
            if private {
                Self::set_dir_root_only(path, true);
            }
        }

        /// The file at `path` has the identity `id` (`None`: none).
        pub(crate) fn set_file_id(path: impl AsRef<Path>, id: Option<(u64, u64)>) {
            FILE_IDS.with(|m| {
                let mut m = m.borrow_mut();
                match id {
                    Some(id) => m.insert(path.as_ref().to_path_buf(), id),
                    None => m.remove(path.as_ref()),
                };
            });
        }
    }

    impl PostureHost for IdTestHost {
        const PROC_ROOT: &'static str = TestHost::PROC_ROOT;
        const HOST_ROOT: &'static str = TestHost::HOST_ROOT;
        fn read<P: AsRef<Path>>(path: P) -> io::Result<Vec<u8>> {
            TestHost::read(path)
        }
        fn read_link<P: AsRef<Path>>(path: P) -> io::Result<PathBuf> {
            TestHost::read_link(path)
        }
        fn read_dir<P: AsRef<Path>>(path: P) -> io::Result<Vec<std::ffi::OsString>> {
            TestHost::read_dir(path)
        }
        fn is_dir(path: &Path) -> bool {
            TestHost::is_dir(path)
        }
        fn exists(path: &Path) -> bool {
            TestHost::exists(path)
        }
        fn dir_owner<P: AsRef<Path>>(path: P) -> Option<u32> {
            TestHost::dir_owner(path)
        }
        fn file_id<P: AsRef<Path>>(path: P) -> Option<(u64, u64)> {
            FILE_IDS.with(|m| m.borrow().get(path.as_ref()).copied())
        }
        fn dir_is_root_only<P: AsRef<Path>>(path: P) -> bool {
            ROOT_ONLY_DIRS.with(|m| m.borrow().contains(path.as_ref()))
        }
        fn dir_is_root_private<P: AsRef<Path>>(path: P) -> bool {
            ROOT_PRIVATE_DIRS.with(|m| m.borrow().contains(path.as_ref()))
        }
        fn file_names_an_auditor<P: AsRef<Path>>(path: P) -> Option<bool> {
            AUDITORS.with(|m| m.borrow().get(path.as_ref()).copied())
        }
        fn dir_ino<P: AsRef<Path>>(path: P) -> Option<u64> {
            TestHost::dir_ino(path)
        }
        fn suspended_ns() -> u64 {
            TestHost::suspended_ns()
        }
        fn clock_tick_ns() -> u64 {
            TestHost::clock_tick_ns()
        }
        fn monotonic_ns() -> u64 {
            TestHost::monotonic_ns()
        }
    }

    /// What the posture consults in the agent, as its tests need it: the
    /// window whether it is open; the unlock capability is `()`. (R08b, lab
    /// PR 251: the engine's shapes and policy are read from the engine
    /// itself, nn-core's; R08c, lab PR 252: so are its judges, which no
    /// test of the posture wires — none fires.)
    impl PostureAgent for TestHost {
        type InstallerWindow = TestWindow;

        fn installer_window_open(window: &TestWindow) -> bool {
            window.open
        }

        type UnlockToken = ();
    }

    /// Lot 2.8j: [`IdTestHost`] as the engine's host too — [`TestHost`]'s
    /// window and unlock, with the files' identities a test gives them (a
    /// rule judged on the image a packaged program ran).
    impl PostureAgent for IdTestHost {
        type InstallerWindow = TestWindow;

        fn installer_window_open(window: &TestWindow) -> bool {
            TestHost::installer_window_open(window)
        }

        type UnlockToken = ();
    }

    /// Lot 2.8j: [`TestHost`]'s reads.
    impl crate::content_host::ContentHost for IdTestHost {
        fn open_read_nofollow(path: &Path) -> io::Result<std::fs::File> {
            TestHost::open_read_nofollow(path)
        }
        fn is_symlink_refusal(err: &io::Error) -> bool {
            TestHost::is_symlink_refusal(err)
        }
    }

    /// R08b (lab PR 251): the engine's tests read shipped lists through the
    /// same host: plain `std` (a final symlink followed, no refusal of its
    /// own), as the content code's portable test host.
    impl crate::content_host::ContentHost for TestHost {
        fn open_read_nofollow(path: &Path) -> io::Result<std::fs::File> {
            std::fs::OpenOptions::new().read(true).open(path)
        }
        fn is_symlink_refusal(_err: &io::Error) -> bool {
            false
        }
    }

    /// A symbolic link at `link` to `target`, as the fixtures of the process
    /// table need one (`exe`, `ns/mnt`): `std::fs::soft_link`, the spelling
    /// of `symlink(2)` that builds on every target — deprecated because
    /// Windows has two kinds of link; these fixtures are a Linux process
    /// table, read back with `std::fs::read_link`.
    #[allow(deprecated)]
    pub(crate) fn symlink<P: AsRef<Path>, Q: AsRef<Path>>(target: P, link: Q) -> io::Result<()> {
        std::fs::soft_link(target, link)
    }
}
