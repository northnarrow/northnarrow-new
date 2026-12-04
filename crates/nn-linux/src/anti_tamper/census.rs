//! The review of #685 (lot 2.8e, F2, F3): the census of the frozen code.
//!
//! While a tree grant is pending — the freeze in force for every outsider,
//! nobody lifted — two threads of the agent `stat` every frozen regular
//! file: one each root of a subtree's mark (every regular file below it),
//! the other each root of a prefix's (the code-class files below it), as
//! the kernel's marks freeze them, no mount crossed. The kernel's
//! `tree_census` counts each of those `stat`s by the thread's region and
//! reads the file's own count of the shared mappings of a descriptor
//! opened for writing (`address_space.i_mmap_writable`), which the kernel
//! keeps at every map, unmap, fork and exit: no process list is read, so
//! no process can be missed between two reads of it.
//!
//! * A file with such a mapping refuses the grant, named ([`hits_message`]):
//!   a store through it reaches the code's pages past every hook.
//! * The kernel's count must be the walk's ([`judge`]): fewer seen (the
//!   program not attached, a `stat` the kernel did not see) or a count it
//!   could not read refuses the grant — never a census taken as whole
//!   that was not.
//! * A frozen regular file with other names (a hard link made before the
//!   window, in a directory no mark covers) is returned ([`Walked::aliases`]):
//!   the caller marks it by its inode (`FROZEN_ALIASES`) before the grant
//!   is pending — a pass of its own, no count read — and refuses a grant
//!   whose census finds one it did not mark (the review's adversarial
//!   pass, C1).
//! * The census's own file ([`Canary`]): a `memfd` the agent maps shared
//!   and writable twice, `stat`ed first on the subtrees' thread — the
//!   kernel must read exactly that count, or the grant is refused: the
//!   offset, the program and this kernel's accounting proved on a file
//!   whose count is known, never trusted (the adversarial pass, B5).
//!
//! The walks run on threads of their own, within [`CENSUS_DEADLINE`] (a
//! file system that does not answer fails the census, never stalls the
//! grant): [`run`].

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::window_tree::{
    CENSUS_BLOCK_WORDS, CENSUS_CANARY, CENSUS_CANARY_MAPS, CENSUS_CANARY_READ, CENSUS_CODE,
    CENSUS_HIT, CENSUS_HIT_KEYS, CENSUS_HITS, CENSUS_SEEN, CENSUS_SLOT_WORDS, CENSUS_SUBTREE,
    CENSUS_TID_CODE, CENSUS_TID_SUBTREE, CENSUS_UNREAD, canary_word, census_block, census_counts,
    code_name_tail, name_words_from_end,
};
use common::wire::InodeKey;
use nn_core::anti_tamper::trusted_installer::{FROZEN, Freeze};

/// How long a census may take before the grant is refused (a file system
/// that does not answer, a host too large).
pub const CENSUS_DEADLINE: Duration = Duration::from_secs(20);

/// The most names a census reads before the grant is refused.
pub const CENSUS_NAMES_MAX: u64 = 4_000_000;

/// The deepest directory a walk descends to (deeper: refused, never
/// skipped).
const DEPTH_MAX: usize = 256;

/// `OVERLAYFS_SUPER_MAGIC`, `FUSE_SUPER_MAGIC` (include/uapi/linux/magic.h).
const OVERLAYFS_MAGIC: u64 = 0x794c_7630;
const FUSE_MAGIC: u64 = 0x6573_5546;

/// `S_IFMT`, `S_IFREG`, `S_IFDIR`.
const S_IFMT: u16 = 0o170_000;
const S_IFREG: u16 = 0o100_000;
const S_IFDIR: u16 = 0o040_000;

/// A census root: a frozen object's canonical path and its region
/// ([`CENSUS_SUBTREE`], [`CENSUS_CODE`]).
pub type Root = (PathBuf, u64);

/// What one walk counted.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Walked {
    /// The frozen regular files `stat`ed (the kernel's `seen`, when it saw
    /// every one).
    pub files: u64,
    /// The names read.
    pub names: u64,
    /// The frozen regular files with other names: each inode once, with
    /// one of its frozen paths.
    pub aliases: Vec<(InodeKey, PathBuf)>,
}

/// The census's walks, on the host or a test's.
pub trait CensusHost: Send + Sync {
    /// The calling thread's id, as the kernel's census reads it.
    fn tid(&self) -> u64;
    /// The walk of `roots` in `region`, on the calling thread; `skip`: the
    /// roots walked by the other thread (never entered here); `points`:
    /// the mount points ([`CensusHost::points`]), passed over. It reads no
    /// file of its own: on a census thread, every `stat` the kernel sees of
    /// a regular file is counted (a read of `/proc/self/mountinfo` sizes its
    /// buffer by one), and a count the walk did not make refuses the grant.
    fn walk(
        &self,
        roots: &[PathBuf],
        region: u64,
        skip: &[PathBuf],
        points: &HashSet<PathBuf>,
        deadline: Instant,
    ) -> Result<Walked, String>;
    /// The mount points of the agent's namespace, read before the census's
    /// threads count (on the caller's).
    fn points(&self) -> HashSet<PathBuf>;
    /// The frozen paths of `keys` below `roots` (a refusal's names).
    fn find(
        &self,
        roots: &[Root],
        keys: &[InodeKey],
        deadline: Instant,
    ) -> Vec<(InodeKey, PathBuf)>;
    /// The census's roots on this host; one that cannot be read (but is
    /// there) refuses.
    fn roots(&self) -> Result<Vec<Root>, String>;
    /// The census's own file ([`Canary`]; `None`: a test's host, whose
    /// kernel slot is the test's).
    fn canary(&self) -> Result<Option<Canary>, String>;
}

/// The host's census: its file systems, its threads.
pub struct HostCensus;

impl CensusHost for HostCensus {
    fn tid(&self) -> u64 {
        // SAFETY: no argument, no failure.
        u64::try_from(unsafe { libc::gettid() }).unwrap_or(0)
    }

    fn walk(
        &self,
        roots: &[PathBuf],
        region: u64,
        skip: &[PathBuf],
        points: &HashSet<PathBuf>,
        deadline: Instant,
    ) -> Result<Walked, String> {
        walk(roots, region, skip, points, deadline, CENSUS_NAMES_MAX)
    }

    fn points(&self) -> HashSet<PathBuf> {
        mount_points()
    }

    fn find(
        &self,
        roots: &[Root],
        keys: &[InodeKey],
        deadline: Instant,
    ) -> Vec<(InodeKey, PathBuf)> {
        let points = mount_points();
        find(roots, keys, &points, deadline)
    }

    fn roots(&self) -> Result<Vec<Root>, String> {
        // the review's adversarial pass (B13): a root not there has
        // nothing to count; one unread is never dropped
        roots_of(FROZEN, &|p| match std::fs::canonicalize(p) {
            Ok(c) => Ok(Some(c)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", p.display())),
        })
    }

    fn canary(&self) -> Result<Option<Canary>, String> {
        Canary::new().map(Some)
    }
}

/// A host with no frozen code (the tests' readers whose grants open): its
/// walks count nothing, as the kernel's slot of a test's maps.
pub struct NothingFrozen;

impl CensusHost for NothingFrozen {
    fn tid(&self) -> u64 {
        HostCensus.tid()
    }
    fn walk(
        &self,
        _: &[PathBuf],
        _: u64,
        _: &[PathBuf],
        _: &HashSet<PathBuf>,
        _: Instant,
    ) -> Result<Walked, String> {
        Ok(Walked::default())
    }
    fn points(&self) -> HashSet<PathBuf> {
        HashSet::new()
    }
    fn find(&self, _: &[Root], _: &[InodeKey], _: Instant) -> Vec<(InodeKey, PathBuf)> {
        Vec::new()
    }
    fn roots(&self) -> Result<Vec<Root>, String> {
        Ok(Vec::new())
    }
    fn canary(&self) -> Result<Option<Canary>, String> {
        Ok(None)
    }
}

/// The review of #685's adversarial pass (B5): the census's own file — a
/// `memfd` mapped shared and writable [`CENSUS_CANARY_MAPS`] times, which
/// the subtrees' thread `stat`s before its walk ([`run`]): the kernel must
/// read that count of it ([`judge`]), or its counts of the frozen files
/// prove nothing (an offset that reads another field, a kernel whose
/// accounting this build does not know). Unmapped when dropped.
pub struct Canary {
    key: InodeKey,
    fd: OwnedFd,
    maps: Vec<usize>,
}

/// The census's own file's length (one page).
const CANARY_LEN: usize = 4096;

impl Canary {
    /// The file made and mapped.
    pub fn new() -> Result<Self, String> {
        let fail = |what: &str| {
            format!(
                "the census's own file {what}: {}",
                std::io::Error::last_os_error()
            )
        };
        // SAFETY: a NUL-terminated name and flags only.
        let raw = unsafe { libc::memfd_create(c"nn-census".as_ptr(), libc::MFD_CLOEXEC) };
        if raw < 0 {
            return Err(fail("not made"));
        }
        // SAFETY: a descriptor this call made, owned from here on.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: the descriptor is ours; a length only.
        if unsafe { libc::ftruncate(fd.as_raw_fd(), CANARY_LEN as libc::off_t) } != 0 {
            return Err(fail("not sized"));
        }
        let mut c = Canary {
            key: InodeKey { dev: 0, ino: 0 },
            fd,
            maps: Vec::new(),
        };
        for _ in 0..CENSUS_CANARY_MAPS {
            // SAFETY: a new mapping of our own descriptor, unmapped when
            // `c` is dropped.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    CANARY_LEN,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    c.fd.as_raw_fd(),
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                return Err(fail("not mapped"));
            }
            c.maps.push(p as usize);
        }
        c.key = statx_at(c.fd.as_raw_fd(), c"", libc::AT_EMPTY_PATH)
            .map_err(|e| format!("the census's own file unread: {e}"))?
            .key;
        Ok(c)
    }

    /// Its `(dev, ino)`, as the kernel keys it.
    pub fn key(&self) -> InodeKey {
        self.key
    }
}

impl Drop for Canary {
    fn drop(&mut self) {
        for &p in &self.maps {
            // SAFETY: a mapping `new` made, of `CANARY_LEN`, unmapped once.
            unsafe {
                libc::munmap(p as *mut libc::c_void, CANARY_LEN);
            }
        }
    }
}

/// The census's roots of the frozen list `frozen`, each canonical (`canon`:
/// `/bin` is `/usr/bin` on a merged-`/usr` host; `None`: not there, its
/// error refuses), once: a subtree's region
/// where an object is both; a root below a subtree's root, or a prefix's
/// below a prefix's, walked with it (a subtree below a prefix is walked
/// on its own: the prefix's walk passes over it). Sorted.
pub fn roots_of(
    frozen: &[(&str, Freeze)],
    canon: &dyn Fn(&Path) -> Result<Option<PathBuf>, String>,
) -> Result<Vec<Root>, String> {
    let mut all: Vec<Root> = Vec::new();
    for (p, how) in frozen {
        let region = match how {
            Freeze::Subtree => CENSUS_SUBTREE,
            Freeze::Code => CENSUS_CODE,
            Freeze::SelfOnly | Freeze::Held => continue,
        };
        let Some(c) = canon(Path::new(p))? else {
            continue;
        };
        match all.iter_mut().find(|(q, _)| *q == c) {
            Some((_, r)) => {
                if region == CENSUS_SUBTREE {
                    *r = CENSUS_SUBTREE;
                }
            }
            None => all.push((c, region)),
        }
    }
    let mut keep: Vec<Root> = all
        .iter()
        .filter(|(p, r)| {
            !all.iter().any(|(q, s)| {
                q != p && p.starts_with(q) && (*s == CENSUS_SUBTREE || *r == CENSUS_CODE)
            })
        })
        .cloned()
        .collect();
    keep.sort();
    Ok(keep)
}

/// The kernel's slot after a census pass, judged against the walks'
/// counts (`files`, per region): the census's own file not read as mapped
/// [`CENSUS_CANARY_MAPS`] times (`canary`: one was given the kernel), a
/// shared writable mapping of a frozen file ([`Refusal::Hits`]), a count
/// the kernel could not read, or fewer (or more) files seen than the walk
/// read — each a refusal.
pub fn judge(
    files: [u64; 2],
    slot: &[u64; CENSUS_SLOT_WORDS],
    canary: bool,
) -> Result<(), Refusal> {
    let read = slot[CENSUS_CANARY_READ as usize];
    if canary && read != canary_word(Some(CENSUS_CANARY_MAPS)) {
        let what = match read {
            0 => "did not see".to_string(),
            u64::MAX => "could not read the count of".to_string(),
            n => format!("read {} shared writable mappings of", n - 1),
        };
        return Err(Refusal::Other(format!(
            "the kernel {what} the census's own file, mapped shared and writable \
             {CENSUS_CANARY_MAPS} times: its counts of the frozen files prove nothing on this \
             kernel"
        )));
    }
    let mut hits = 0u64;
    let mut keys = Vec::new();
    for region in [CENSUS_SUBTREE, CENSUS_CODE] {
        let b = &slot[census_block(region)..census_block(region) + CENSUS_BLOCK_WORDS as usize];
        let n = b[CENSUS_HITS as usize];
        hits = hits.saturating_add(n);
        for i in 0..n.min(u64::from(CENSUS_HIT_KEYS)) as usize {
            let at = CENSUS_HIT as usize + 2 * i;
            let key = InodeKey {
                dev: b[at],
                ino: b[at + 1],
            };
            if key.ino != 0 && !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    if hits > 0 {
        return Err(Refusal::Hits { count: hits, keys });
    }
    for (i, region) in [CENSUS_SUBTREE, CENSUS_CODE].into_iter().enumerate() {
        let b = census_block(region);
        let what = if region == CENSUS_SUBTREE {
            "the frozen subtrees"
        } else {
            "the system prefixes"
        };
        let unread = slot[b + CENSUS_UNREAD as usize];
        if unread > 0 {
            return Err(Refusal::Other(format!(
                "the kernel could not read the mapping count of {unread} frozen files in {what}"
            )));
        }
        let seen = slot[b + CENSUS_SEEN as usize];
        if seen != files[i] {
            return Err(Refusal::Other(format!(
                "the kernel counted {seen} of the {} frozen files the census read in {what} (its \
                 program not attached, or a file changed under it): the census is not whole",
                files[i]
            )));
        }
    }
    Ok(())
}

/// Why a census refuses the grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Files of the frozen code with a shared writable mapping: how many,
    /// and the first ones' keys.
    Hits { count: u64, keys: Vec<InodeKey> },
    /// The census could not be taken whole.
    Other(String),
}

/// A census's hits named: `count` files, the paths found of `keys`
/// (`named`), each other key by its device and inode.
pub fn hits_message(count: u64, keys: &[InodeKey], named: &[(InodeKey, PathBuf)]) -> String {
    let mut shown: Vec<String> = Vec::new();
    for k in keys {
        let paths: Vec<String> = named
            .iter()
            .filter(|(n, _)| n == k)
            .map(|(_, p)| p.display().to_string())
            .collect();
        if paths.is_empty() {
            shown.push(format!(
                "inode {} on device {}:{}",
                k.ino,
                k.dev >> 20,
                k.dev & 0xf_ffff
            ));
        } else {
            shown.push(paths.join(" = "));
        }
    }
    format!(
        "a shared writable mapping of the frozen system code, taken before the window: {} ({count} \
         file(s); no hook sees a store through a mapping — find its holder with `fuser -v <file>` \
         and end it before the window)",
        shown.join("; ")
    )
}

/// One census pass: `jobs` (the subtrees' region's, the prefixes'), each
/// on a thread of its own whose id `write_slot` gives the kernel before
/// the job starts, with the census's own file (`canary`, `stat`ed by the
/// subtrees' thread first); within `deadline`. The caller reads the slot,
/// then empties it, whatever this answers.
pub fn run(
    host: &Arc<dyn CensusHost>,
    jobs: [Option<Job>; 2],
    canary: Option<&Canary>,
    write_slot: &mut dyn FnMut([u64; CENSUS_SLOT_WORDS]) -> Result<(), String>,
    deadline: Instant,
) -> Result<[Walked; 2], String> {
    if canary.is_some() && jobs[0].is_none() {
        return Err("the census's own file has no thread to be read on".to_string());
    }
    let look = canary.map(|c| c.fd.as_raw_fd());
    let (tid_tx, tid_rx) = mpsc::channel::<(usize, u64)>();
    let (res_tx, res_rx) = mpsc::channel::<(usize, Result<Walked, String>)>();
    let mut gos = Vec::new();
    for (i, job) in jobs.into_iter().enumerate() {
        let Some(job) = job else {
            continue;
        };
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let host = Arc::clone(host);
        let (tid_tx, res_tx) = (tid_tx.clone(), res_tx.clone());
        std::thread::Builder::new()
            .name(format!("nn-census-{i}"))
            .spawn(move || {
                // the core's set, as every thread the core starts: every
                // frozen directory is read
                crate::caps::restore_core();
                if tid_tx.send((i, host.tid())).is_err() || go_rx.recv().is_err() {
                    return;
                }
                if let (0, Some(fd)) = (i, look) {
                    // the kernel reads its count here (`tree_census`)
                    let _ = statx_at(fd, c"", libc::AT_EMPTY_PATH);
                }
                let _ = res_tx.send((i, job(&*host)));
            })
            .map_err(|e| format!("the census not started: {e}"))?;
        gos.push(go_tx);
    }
    drop((tid_tx, res_tx));
    let left = || deadline.saturating_duration_since(Instant::now());
    let mut slot = [0u64; CENSUS_SLOT_WORDS];
    for _ in 0..gos.len() {
        let (i, tid) = tid_rx
            .recv_timeout(left())
            .map_err(|_| "the census's threads did not start".to_string())?;
        if tid == 0 {
            return Err("a census thread's id unread".to_string());
        }
        let word = if i == 0 {
            CENSUS_TID_SUBTREE
        } else {
            CENSUS_TID_CODE
        };
        slot[word as usize] = tid;
    }
    if let Some(c) = canary {
        slot[CENSUS_CANARY as usize] = c.key.dev;
        slot[CENSUS_CANARY as usize + 1] = c.key.ino;
    }
    write_slot(slot)?;
    for go in &gos {
        go.send(())
            .map_err(|_| "a census thread ended before its walk".to_string())?;
    }
    let mut out = [Walked::default(), Walked::default()];
    for _ in 0..gos.len() {
        match res_rx.recv_timeout(left()) {
            Ok((i, Ok(w))) => out[i] = w,
            Ok((_, Err(e))) => return Err(e),
            Err(_) => {
                return Err(format!(
                    "the census did not end within {} s (a file system that does not answer, or \
                     too many files)",
                    CENSUS_DEADLINE.as_secs()
                ));
            }
        }
    }
    Ok(out)
}

/// A census thread's work.
pub type Job = Box<dyn FnOnce(&dyn CensusHost) -> Result<Walked, String> + Send>;

/// `f` on a thread of its own, its answer within `deadline` (`None` past
/// it).
pub fn bounded<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
    deadline: Instant,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("nn-census-name".to_string())
        .spawn(move || {
            crate::caps::restore_core();
            let _ = tx.send(f());
        })
        .ok()?;
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
}

/// One object as `statx` read it (no link followed, no automount).
#[derive(Debug, Clone, Copy)]
struct Stx {
    mode: u16,
    uid: u32,
    nlink: u32,
    key: InodeKey,
    mnt: u64,
}

/// `statx(dir, name)`: no link followed, no automount triggered; the
/// mount id required (5.8).
fn statx_at(dir: i32, name: &CStr, flags: i32) -> std::io::Result<Stx> {
    // SAFETY: `statx` is plain old data, valid when zeroed.
    let mut sx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `name` is NUL-terminated and outlives the call; `sx` is this
    // call's.
    let rc = unsafe {
        libc::statx(
            dir,
            name.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT | flags,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            &mut sx,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if sx.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(std::io::Error::other("no mount id"));
    }
    Ok(Stx {
        mode: sx.stx_mode,
        uid: sx.stx_uid,
        nlink: sx.stx_nlink,
        key: InodeKey {
            dev: (u64::from(sx.stx_dev_major) << 20) | u64::from(sx.stx_dev_minor),
            ino: sx.stx_ino,
        },
        mnt: sx.stx_mnt_id,
    })
}

/// `openat(dir, name)` as a directory: no link followed.
fn open_dir(dir: i32, name: &CStr) -> std::io::Result<OwnedFd> {
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let fd = unsafe {
        libc::openat(
            dir,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a new descriptor the kernel gave this call alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The file system type of the directory `fd` (`fstatfs`).
#[allow(clippy::unnecessary_cast)]
fn fs_magic(fd: &OwnedFd) -> std::io::Result<u64> {
    // SAFETY: `statfs` is plain old data, valid when zeroed.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a descriptor the caller owns, a buffer this call owns.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st.f_type as u64)
}

/// The names in the directory `dir` and their types (`d_type`; `.` and
/// `..` left out).
fn dir_entries(dir: &OwnedFd) -> std::io::Result<Vec<(CString, u8)>> {
    // SAFETY: a new descriptor of the caller's directory, owned by the
    // stream below once it is made.
    let fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is this call's own; on success the stream owns it.
    let d = unsafe { libc::fdopendir(fd) };
    if d.is_null() {
        let e = std::io::Error::last_os_error();
        // SAFETY: not taken by a stream.
        unsafe { libc::close(fd) };
        return Err(e);
    }
    // SAFETY: a new stream, at its start (the duplicate shares the offset).
    unsafe { libc::rewinddir(d) };
    let mut out = Vec::new();
    let r = loop {
        // SAFETY: `errno` is this thread's.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: the open stream of this call.
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            let e = std::io::Error::last_os_error();
            break if e.raw_os_error() == Some(0) {
                Ok(())
            } else {
                Err(e)
            };
        }
        // SAFETY: a NUL-terminated name in the entry `readdir` gave.
        let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            // SAFETY: the same entry.
            out.push((name.to_owned(), unsafe { (*ent).d_type }));
        }
    };
    // SAFETY: the stream of this call, closed once.
    unsafe { libc::closedir(d) };
    r.map(|()| out)
}

/// Gone: the name holds nothing now (a prefix's data, removed).
fn gone(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(libc::ENOENT)
}

/// The mount points of the agent's namespace (`/proc/self/mountinfo`): a
/// walk enters none of them, asks nothing of what is mounted there (the
/// freeze's walk stops at a file system's root).
fn mount_points() -> HashSet<PathBuf> {
    let text = antitamper_bpf::kernel_roots::read_text("/proc/self/mountinfo").unwrap_or_default();
    parse_points(&text)
}

/// `mountinfo`'s mount points (its fifth field, octal escapes undone).
fn parse_points(text: &str) -> HashSet<PathBuf> {
    text.lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(|p| PathBuf::from(OsStr::from_bytes(&unescape(p))))
        .collect()
}

/// `mountinfo`'s octal escapes (`\040` …) undone.
fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn cstr(p: &Path) -> Result<CString, String> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| format!("{}: a NUL in the path", p.display()))
}

/// The walk of `roots` in `region` (the census's counts): each regular
/// file `stat`ed once, counted as the kernel counts it
/// (`census_counts`, its name's class), its other names noted; no mount
/// entered (`points`, and a directory on another mount than its root's),
/// no link followed; the roots of `skip` passed over. A root on overlayfs
/// or FUSE refuses (its files' mappings are counted on the layers
/// beneath, or by no kernel at all); a directory that cannot be read (not
/// gone), the deadline or `names_max` too.
pub(crate) fn walk(
    roots: &[PathBuf],
    region: u64,
    skip: &[PathBuf],
    points: &HashSet<PathBuf>,
    deadline: Instant,
    names_max: u64,
) -> Result<Walked, String> {
    let mut w = Walked::default();
    let mut aliases: HashMap<InodeKey, PathBuf> = HashMap::new();
    let mut note = |w: &mut Walked, path: &Path, name: &[u8], st: &Stx| {
        let (l, p, k) = name_words_from_end(name);
        let named = region == CENSUS_CODE && code_name_tail(l, p, k);
        if census_counts(region, st.mode, st.uid, named) {
            w.files += 1;
            if st.nlink > 1 {
                aliases.entry(st.key).or_insert_with(|| path.to_path_buf());
            }
        }
    };
    visit(roots, skip, points, deadline, names_max, &mut w, &mut note)?;
    let mut list: Vec<(InodeKey, PathBuf)> = aliases.into_iter().collect();
    list.sort_by_key(|(k, _)| (k.dev, k.ino));
    w.aliases = list;
    Ok(w)
}

/// The paths of `keys` below `roots` (no census counted: the caller
/// emptied the slot), at most four each.
pub(crate) fn find(
    roots: &[Root],
    keys: &[InodeKey],
    points: &HashSet<PathBuf>,
    deadline: Instant,
) -> Vec<(InodeKey, PathBuf)> {
    let mut out: Vec<(InodeKey, PathBuf)> = Vec::new();
    let paths: Vec<PathBuf> = roots.iter().map(|(p, _)| p.clone()).collect();
    let mut w = Walked::default();
    let mut note = |_: &mut Walked, path: &Path, _: &[u8], st: &Stx| {
        if keys.contains(&st.key) && out.iter().filter(|(k, _)| *k == st.key).count() < 4 {
            out.push((st.key, path.to_path_buf()));
        }
    };
    let _ = visit(
        &paths,
        &[],
        points,
        deadline,
        CENSUS_NAMES_MAX,
        &mut w,
        &mut note,
    );
    out
}

/// What a walk does with each regular file it `stat`s: its tally, its
/// path, its name, its `statx`.
type Note<'a> = dyn FnMut(&mut Walked, &Path, &[u8], &Stx) + 'a;

/// The walk under [`walk`] and [`find`]: each regular file `stat`ed once
/// and given to `note` ([`Note`]).
fn visit(
    roots: &[PathBuf],
    skip: &[PathBuf],
    points: &HashSet<PathBuf>,
    deadline: Instant,
    names_max: u64,
    w: &mut Walked,
    note: &mut Note<'_>,
) -> Result<(), String> {
    let skipped = |p: &Path| skip.iter().any(|s| s == p);
    for root in roots {
        if skipped(root) {
            continue;
        }
        let c = cstr(root)?;
        let st = match statx_at(libc::AT_FDCWD, &c, 0) {
            Ok(s) => s,
            Err(e) if gone(&e) => continue,
            Err(e) => return Err(format!("{}: {e}", root.display())),
        };
        w.names += 1;
        let name = root.file_name().map(OsStr::as_bytes).unwrap_or(b"");
        if st.mode & S_IFMT == S_IFREG {
            note(w, root, name, &st);
            continue;
        }
        if st.mode & S_IFMT != S_IFDIR {
            continue;
        }
        let fd = open_dir(libc::AT_FDCWD, &c).map_err(|e| format!("{}: {e}", root.display()))?;
        match fs_magic(&fd) {
            Ok(OVERLAYFS_MAGIC) | Ok(FUSE_MAGIC) => {
                return Err(format!(
                    "{} is on an overlay or FUSE file system: the mappings of its files are not \
                     counted there",
                    root.display()
                ));
            }
            Ok(_) => {}
            Err(e) => return Err(format!("{}: {e}", root.display())),
        }
        // the directory pending, its parent's descriptor kept while any is
        let mut stack: Vec<(Arc<OwnedFd>, CString, PathBuf, usize)> = Vec::new();
        let top = Arc::new(fd);
        let mut dirs: Vec<(Arc<OwnedFd>, PathBuf, usize)> = vec![(top, root.clone(), 0)];
        loop {
            let (dir, path, depth) = match dirs.pop() {
                Some(d) => d,
                None => match stack.pop() {
                    Some((parent, name, path, depth)) => {
                        let fd = match open_dir(parent.as_raw_fd(), &name) {
                            Ok(f) => f,
                            Err(e) if gone(&e) => continue,
                            Err(e) => return Err(format!("{}: {e}", path.display())),
                        };
                        // another mount (one made after the table was read):
                        // not entered
                        match statx_at(fd.as_raw_fd(), c"", libc::AT_EMPTY_PATH) {
                            Ok(s) if s.mnt == st.mnt => {}
                            Ok(_) => continue,
                            Err(e) => return Err(format!("{}: {e}", path.display())),
                        }
                        (Arc::new(fd), path, depth)
                    }
                    None => break,
                },
            };
            if depth > DEPTH_MAX {
                return Err(format!(
                    "{}: deeper than {DEPTH_MAX} directories",
                    path.display()
                ));
            }
            let entries = match dir_entries(&dir) {
                Ok(e) => e,
                Err(e) if gone(&e) => continue,
                Err(e) => return Err(format!("{}: {e}", path.display())),
            };
            for (name, dtype) in entries {
                w.names += 1;
                if w.names > names_max {
                    return Err(format!(
                        "more than {names_max} names below the frozen roots"
                    ));
                }
                if w.names.is_multiple_of(4096) && Instant::now() > deadline {
                    return Err(format!(
                        "the census did not end within {} s",
                        CENSUS_DEADLINE.as_secs()
                    ));
                }
                let child = path.join(OsStr::from_bytes(name.to_bytes()));
                if points.contains(&child) || skipped(&child) {
                    continue;
                }
                match dtype {
                    libc::DT_DIR => stack.push((Arc::clone(&dir), name, child, depth + 1)),
                    libc::DT_REG | libc::DT_UNKNOWN => {
                        // never through a link (a file system that gives no
                        // type: a link's target is not the entry's, and its
                        // `stat` would be counted as the entry's)
                        let s = match statx_at(dir.as_raw_fd(), &name, libc::AT_SYMLINK_NOFOLLOW) {
                            Ok(s) => s,
                            Err(e) if gone(&e) => continue,
                            Err(e) => return Err(format!("{}: {e}", child.display())),
                        };
                        if s.mode & S_IFMT == S_IFREG {
                            note(w, &child, name.to_bytes(), &s);
                        } else if s.mode & S_IFMT == S_IFDIR && s.mnt == st.mnt {
                            stack.push((Arc::clone(&dir), name, child, depth + 1));
                        }
                    }
                    // a link, a device, a pipe, a socket: no file's content
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nn-census-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    /// The roots: canonical, once, a subtree's region winning; nothing
    /// below a subtree's root, nor a prefix below a prefix; a subtree below
    /// a prefix kept (the prefix's walk passes over it); `/` and the
    /// rename-only marks never.
    #[test]
    fn the_census_roots_are_the_marks_regions_once() {
        let canon = |p: &Path| -> Result<Option<PathBuf>, String> {
            let s = p.to_str().ok_or("not UTF-8")?;
            Ok(Some(PathBuf::from(match s {
                "/bin" => "/usr/bin",
                "/lib32" => "/usr/lib32",
                "/gone" => return Ok(None),
                "/unread" => return Err("/unread: permission denied".to_string()),
                other => other,
            })))
        };
        let r = roots_of(
            &[
                ("/usr/bin", Freeze::Subtree),
                ("/bin", Freeze::Subtree),
                ("/usr/bin/x", Freeze::Subtree),
                ("/usr", Freeze::Code),
                ("/lib32", Freeze::Code),
                ("/usr", Freeze::SelfOnly),
                ("/", Freeze::Held),
                ("/etc", Freeze::Code),
                ("/etc/ld.so.preload", Freeze::Subtree),
                ("/gone", Freeze::Subtree),
            ],
            &canon,
        )
        .unwrap();
        assert_eq!(
            r,
            vec![
                (PathBuf::from("/etc"), CENSUS_CODE),
                (PathBuf::from("/etc/ld.so.preload"), CENSUS_SUBTREE),
                (PathBuf::from("/usr"), CENSUS_CODE),
                (PathBuf::from("/usr/bin"), CENSUS_SUBTREE),
            ]
        );
        // the review's adversarial pass (B13): a root that is there but
        // cannot be read refuses, never dropped
        let e = roots_of(
            &[("/usr", Freeze::Code), ("/unread", Freeze::Subtree)],
            &canon,
        )
        .unwrap_err();
        assert!(e.contains("/unread"), "{e}");
        // the host's list: every root a subtree's or a prefix's
        let host = roots_of(FROZEN, &|p| Ok(Some(p.to_path_buf()))).unwrap();
        assert!(
            host.iter()
                .any(|(p, r)| p == Path::new("/usr/lib") && *r == CENSUS_SUBTREE)
        );
        assert!(
            host.iter()
                .any(|(p, r)| p == Path::new("/usr") && *r == CENSUS_CODE)
        );
        assert!(!host.iter().any(|(p, _)| p == Path::new("/")));
    }

    /// A subtree's walk counts every regular file once, notes each inode
    /// with other names once, passes over links, a skipped root and a
    /// mount point; a prefix's counts only the code-class files (root's:
    /// none here, the test runs unprivileged or not).
    #[test]
    fn a_walk_counts_each_frozen_regular_file_and_notes_its_other_names() {
        let d = tmp("walk");
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::create_dir_all(d.join("skip")).unwrap();
        std::fs::create_dir_all(d.join("mnt")).unwrap();
        std::fs::write(d.join("a/one"), b"1").unwrap();
        std::fs::write(d.join("a/b/two.so"), b"2").unwrap();
        std::fs::hard_link(d.join("a/one"), d.join("a/b/one-again")).unwrap();
        std::os::unix::fs::symlink(d.join("a/one"), d.join("a/link")).unwrap();
        std::fs::write(d.join("skip/no"), b"x").unwrap();
        std::fs::write(d.join("mnt/no"), b"x").unwrap();
        let points: HashSet<PathBuf> = [d.join("mnt")].into_iter().collect();
        let w = walk(
            std::slice::from_ref(&d),
            CENSUS_SUBTREE,
            &[d.join("skip")],
            &points,
            far(),
            CENSUS_NAMES_MAX,
        )
        .unwrap();
        assert_eq!(w.files, 3, "one, two.so, one-again: {w:?}");
        assert_eq!(w.aliases.len(), 1, "{w:?}");
        assert!(w.aliases[0].1.ends_with("one") || w.aliases[0].1.ends_with("one-again"));
        // a prefix's region: only root's code
        let c = walk(
            std::slice::from_ref(&d),
            CENSUS_CODE,
            &[],
            &points,
            far(),
            CENSUS_NAMES_MAX,
        )
        .unwrap();
        // SAFETY: no argument.
        let root = unsafe { libc::geteuid() } == 0;
        assert_eq!(
            c.files,
            if root { 1 } else { 0 },
            "two.so is code by its name: {c:?}"
        );
        // a single root file
        let f = walk(
            &[d.join("a/one")],
            CENSUS_SUBTREE,
            &[],
            &HashSet::new(),
            far(),
            CENSUS_NAMES_MAX,
        )
        .unwrap();
        assert_eq!(f.files, 1);
        let k = w.aliases[0].0;
        let found = find(&[(d.clone(), CENSUS_SUBTREE)], &[k], &points, far());
        assert_eq!(found.len(), 2, "both names: {found:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The bounds refuse, never cut the census short: too many names, the
    /// deadline, a root that cannot be read; a root that is not there is
    /// passed over (nothing to count).
    #[test]
    fn a_walk_that_cannot_end_whole_refuses() {
        let d = tmp("bounds");
        for i in 0..10 {
            std::fs::write(d.join(format!("f{i}")), b"x").unwrap();
        }
        let e = walk(
            std::slice::from_ref(&d),
            CENSUS_SUBTREE,
            &[],
            &HashSet::new(),
            far(),
            5,
        )
        .unwrap_err();
        assert!(e.contains("more than 5 names"), "{e}");
        let w = walk(
            &[d.join("absent")],
            CENSUS_SUBTREE,
            &[],
            &HashSet::new(),
            far(),
            CENSUS_NAMES_MAX,
        )
        .unwrap();
        assert_eq!(w, Walked::default());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn slot(sub: [u64; 3], code: [u64; 3], keys: &[(u64, u64)]) -> [u64; CENSUS_SLOT_WORDS] {
        let mut s = [0u64; CENSUS_SLOT_WORDS];
        for (region, v) in [(CENSUS_SUBTREE, sub), (CENSUS_CODE, code)] {
            let b = census_block(region);
            s[b + CENSUS_SEEN as usize] = v[0];
            s[b + CENSUS_UNREAD as usize] = v[1];
            s[b + CENSUS_HITS as usize] = v[2];
        }
        // the census's own file read as mapped as it is
        s[CENSUS_CANARY_READ as usize] = canary_word(Some(CENSUS_CANARY_MAPS));
        let b = census_block(CENSUS_SUBTREE) + CENSUS_HIT as usize;
        for (i, (dev, ino)) in keys.iter().enumerate() {
            s[b + 2 * i] = *dev;
            s[b + 2 * i + 1] = *ino;
        }
        s
    }

    /// The verdict: a hit refuses with its keys; an unread count, or a
    /// count the kernel did not see whole (fewer, or more), refuses; the
    /// kernel's counts equal to the walks', none mapped: whole.
    #[test]
    fn a_census_is_whole_only_when_the_kernel_saw_every_file_unmapped() {
        assert_eq!(
            judge([10, 4], &slot([10, 0, 0], [4, 0, 0], &[]), true),
            Ok(())
        );
        assert_eq!(
            judge(
                [10, 4],
                &slot([10, 0, 1], [4, 0, 0], &[(8 << 20 | 1, 42)]),
                true
            ),
            Err(Refusal::Hits {
                count: 1,
                keys: vec![InodeKey {
                    dev: 8 << 20 | 1,
                    ino: 42
                }]
            })
        );
        // more hits than keys: the count says so
        match judge(
            [10, 4],
            &slot([10, 0, 9], [4, 0, 0], &[(1, 1), (1, 2), (1, 3), (1, 4)]),
            true,
        ) {
            Err(Refusal::Hits { count, keys }) => {
                assert_eq!(count, 9);
                assert_eq!(keys.len(), 4);
            }
            other => panic!("{other:?}"),
        }
        for (s, what) in [
            (
                slot([10, 1, 0], [4, 0, 0], &[]),
                "could not read the mapping count of 1",
            ),
            (slot([9, 0, 0], [4, 0, 0], &[]), "counted 9 of the 10"),
            (slot([10, 0, 0], [0, 0, 0], &[]), "counted 0 of the 4"),
            (slot([11, 0, 0], [4, 0, 0], &[]), "counted 11 of the 10"),
        ] {
            match judge([10, 4], &s, true) {
                Err(Refusal::Other(e)) => assert!(e.contains(what), "{e}"),
                other => panic!("{what}: {other:?}"),
            }
        }
        // the review's adversarial pass (B5): the census's own file not
        // read as mapped twice refuses — before any hit it would explain
        for (read, what) in [
            (0, "did not see"),
            (1, "read 0 shared writable mappings"),
            (2, "read 1 shared writable mappings"),
            (4, "read 3 shared writable mappings"),
            (u64::MAX, "could not read the count"),
        ] {
            let mut s = slot([10, 0, 1], [4, 0, 0], &[(1, 1)]);
            s[CENSUS_CANARY_READ as usize] = read;
            match judge([10, 4], &s, true) {
                Err(Refusal::Other(e)) => {
                    assert!(e.contains(what) && e.contains("own file"), "{e}")
                }
                other => panic!("{what}: {other:?}"),
            }
            // a test's host gives none: nothing to read
            let s = slot([10, 0, 0], [4, 0, 0], &[]);
            let mut s0 = s;
            s0[CENSUS_CANARY_READ as usize] = read;
            assert_eq!(judge([10, 4], &s0, false), Ok(()), "{what}");
        }
        // a refusal names what it found, and what it did not by its key
        let k = InodeKey {
            dev: 8 << 20 | 1,
            ino: 42,
        };
        let m = hits_message(
            2,
            &[k, InodeKey { dev: 7, ino: 9 }],
            &[(k, PathBuf::from("/usr/lib/x.so"))],
        );
        assert!(
            m.contains("/usr/lib/x.so") && m.contains("inode 9 on device 0:7"),
            "{m}"
        );
        assert!(m.contains("fuser -v"), "{m}");
    }

    struct Fake;
    impl CensusHost for Fake {
        fn tid(&self) -> u64 {
            HostCensus.tid()
        }
        fn points(&self) -> HashSet<PathBuf> {
            HashSet::new()
        }
        fn walk(
            &self,
            _: &[PathBuf],
            region: u64,
            _: &[PathBuf],
            _: &HashSet<PathBuf>,
            _: Instant,
        ) -> Result<Walked, String> {
            Ok(Walked {
                files: region,
                ..Walked::default()
            })
        }
        fn find(&self, _: &[Root], _: &[InodeKey], _: Instant) -> Vec<(InodeKey, PathBuf)> {
            Vec::new()
        }
        fn roots(&self) -> Result<Vec<Root>, String> {
            Ok(Vec::new())
        }
        fn canary(&self) -> Result<Option<Canary>, String> {
            Ok(None)
        }
    }

    /// A pass: each job on a thread of its own, the two threads' ids given
    /// the kernel before either starts (two different threads, none the
    /// caller's), each job's walk returned in its region's place; a job
    /// past the deadline refuses.
    #[test]
    fn a_pass_runs_each_region_on_its_own_counted_thread() {
        let host: Arc<dyn CensusHost> = Arc::new(Fake);
        let mut written = Vec::new();
        let jobs: [Option<Job>; 2] = [
            Some(Box::new(|h: &dyn CensusHost| {
                h.walk(&[], CENSUS_SUBTREE, &[], &HashSet::new(), far())
            })),
            Some(Box::new(|h: &dyn CensusHost| {
                h.walk(&[], CENSUS_CODE, &[], &HashSet::new(), far())
            })),
        ];
        let canary = Canary::new().unwrap();
        let out = run(
            &host,
            jobs,
            Some(&canary),
            &mut |s| {
                written.push(s);
                Ok(())
            },
            far(),
        )
        .unwrap();
        assert_eq!(out[0].files, CENSUS_SUBTREE);
        assert_eq!(out[1].files, CENSUS_CODE);
        assert_eq!(written.len(), 1);
        let (a, b) = (
            written[0][CENSUS_TID_SUBTREE as usize],
            written[0][CENSUS_TID_CODE as usize],
        );
        assert!(a != 0 && b != 0 && a != b, "{a} {b}");
        assert_ne!(a, HostCensus.tid(), "not the caller's");
        // the census's own file given the kernel by its key (the subtrees'
        // thread `stat`s it before its walk)
        assert_ne!(canary.key().ino, 0);
        assert_eq!(written[0][CENSUS_CANARY as usize], canary.key().dev);
        assert_eq!(written[0][CENSUS_CANARY as usize + 1], canary.key().ino);
        // with no subtrees' thread to read it on: refused
        let only_code: [Option<Job>; 2] = [
            None,
            Some(Box::new(|h: &dyn CensusHost| {
                h.walk(&[], CENSUS_CODE, &[], &HashSet::new(), far())
            })),
        ];
        let e = run(&host, only_code, Some(&canary), &mut |_| Ok(()), far()).unwrap_err();
        assert!(e.contains("own file"), "{e}");
        let slow: [Option<Job>; 2] = [
            Some(Box::new(|_: &dyn CensusHost| {
                std::thread::sleep(Duration::from_millis(400));
                Ok(Walked::default())
            })),
            None,
        ];
        let e = run(
            &host,
            slow,
            None,
            &mut |_| Ok(()),
            Instant::now() + Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(e.contains("did not end"), "{e}");
    }

    #[test]
    fn mount_points_are_read_with_their_escapes() {
        let p = parse_points(
            "22 1 0:21 / /sys rw - sysfs sysfs rw\n99 22 0:50 / /usr/share/a\\040b rw - fuse x rw\n",
        );
        assert!(p.contains(Path::new("/sys")));
        assert!(p.contains(Path::new("/usr/share/a b")));
    }
}
