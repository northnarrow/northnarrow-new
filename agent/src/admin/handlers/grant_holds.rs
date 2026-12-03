//! Lot 2.8e (D5's alias model, A1 and A6): what holds the frozen system
//! code at a tree grant beyond the freeze's hooks, read while the grant is
//! pending — the freeze already in force for every outsider, so neither
//! can be made anew in the meantime:
//!
//! * a mount whose mount point is on or below a frozen subtree or a path
//!   the pre-grant check reads ([`covers`]): the check reads by path and
//!   would read the cover, the window's marks would land on it (`stat`
//!   follows it), and what it hides could show through later;
//! * a writable shared mapping of the frozen code an outsider took before
//!   the window ([`scan`]): no hook sees a store through it.
//!
//! Either refuses the grant, signed with what was found
//! (`trusted_installer_tree_grant_refused`).

use nn_core::anti_tamper::trusted_installer::{FROZEN, Freeze};

/// One mount of a `mountinfo` (proc(5)): its id, its super block's device
/// (`major:minor`, as `/proc/<pid>/maps` gives a mapping's), its root in
/// its file system, its mount point, its type and its super block's
/// options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::admin) struct Mount {
    pub id: u32,
    pub dev: (u32, u32),
    pub root: String,
    pub point: String,
    pub fstype: String,
    pub superopts: String,
}

/// The octal escapes `mountinfo` and `maps` write (`\040`, `\012` …) undone.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let octal = b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c));
        let v = if octal {
            u16::from(b[i + 1] - b'0') * 64
                + u16::from(b[i + 2] - b'0') * 8
                + u16::from(b[i + 3] - b'0')
        } else {
            u16::MAX
        };
        if let Ok(byte) = u8::try_from(v) {
            out.push(byte);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The mounts of a `mountinfo`, in its order (a later mount at the same
/// point is above an earlier one). A line not understood is left out.
pub(in crate::admin) fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|l| {
            let (left, right) = l.split_once(" - ")?;
            let f: Vec<&str> = left.split(' ').collect();
            if f.len() < 6 {
                return None;
            }
            let (ma, mi) = f[2].split_once(':')?;
            let mut r = right.splitn(3, ' ');
            let fstype = r.next()?.to_string();
            let _source = r.next();
            Some(Mount {
                id: f[0].parse().ok()?,
                dev: (ma.parse().ok()?, mi.parse().ok()?),
                root: unescape(f[3]),
                point: unescape(f[4]),
                fstype,
                superopts: r.next().unwrap_or("").to_string(),
            })
        })
        .collect()
}

/// `path` is `base` or below it (absolute paths, no trailing `/`).
fn at_or_below(path: &str, base: &str) -> bool {
    base == "/" || path == base || path.strip_prefix(base).is_some_and(|r| r.starts_with('/'))
}

/// [`at_or_below`] for a `pattern` with a `*` in one or more of its
/// components (`/etc/python3*`: any name starting `python3`).
fn glob_at_or_below(path: &str, pattern: &str) -> bool {
    if !pattern.contains('*') {
        return at_or_below(path, pattern);
    }
    let mut p = path.split('/').filter(|c| !c.is_empty());
    for want in pattern.split('/').filter(|c| !c.is_empty()) {
        let Some(got) = p.next() else {
            return false;
        };
        let ok = match want.split_once('*') {
            Some((pre, post)) => {
                got.len() >= pre.len() + post.len() && got.starts_with(pre) && got.ends_with(post)
            }
            None => got == want,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// The paths a cover may not sit on or below at the grant: every frozen
/// subtree (and its canonical path: `/bin` is `/usr/bin` on a merged-`/usr`
/// host, `canon`), and every file and directory the pre-grant check reads.
pub(in crate::admin) fn held_paths(canon: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |p: String| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    let checked = super::pregrant::CHECKED_DIRS
        .iter()
        .chain(super::pregrant::CHECKED_FILES)
        .map(|d| format!("/{d}"));
    let subtrees = FROZEN
        .iter()
        .filter(|(_, h)| *h == Freeze::Subtree)
        .map(|(p, _)| (*p).to_string());
    for p in subtrees.chain(checked) {
        if let Some(c) = canon(&p) {
            push(c);
        }
        push(p);
    }
    for (d, _) in super::pregrant::STARTUP_DIRS {
        push(format!("/{d}"));
    }
    out
}

/// The mounts of PID 1's namespace (`mounts`) whose mount point is on or
/// below a path of `held` ([`held_paths`]), each named (its point, type
/// and id). A mount above them (`/usr`, `/var`, `/boot` on a file system
/// of their own) is a host's layout: it is held in the window by the
/// kernel (`tree_frz_umount`), never refused here.
pub(in crate::admin) fn covers(mounts: &[Mount], held: &[String]) -> Vec<String> {
    mounts
        .iter()
        .filter(|m| held.iter().any(|h| glob_at_or_below(&m.point, h)))
        .map(|m| format!("{} ({}, mount {})", m.point, m.fstype, m.id))
        .collect()
}

/// The overlays of `mounts` whose upper layer (or work directory) is on or
/// below a path of `held` — a frozen subtree written through another name;
/// or is not an absolute path (where it is cannot be told). Each named.
pub(in crate::admin) fn overlays_on_held(mounts: &[Mount], held: &[String]) -> Vec<String> {
    mounts
        .iter()
        .filter(|m| m.fstype == "overlay")
        .filter_map(|m| {
            let layers: Vec<String> = m
                .superopts
                .split(',')
                .filter_map(|o| {
                    o.strip_prefix("upperdir=")
                        .or_else(|| o.strip_prefix("workdir="))
                })
                .map(unescape)
                .collect();
            let bad = layers
                .iter()
                .find(|l| !l.starts_with('/') || held.iter().any(|h| glob_at_or_below(l, h)))?;
            Some(format!(
                "the overlay at {} (mount {}) writes to {bad}",
                m.point, m.id
            ))
        })
        .collect()
}

/// The mount `path` is on in `mounts`: the longest mount point it is at or
/// below, the last one at that point (the top of a stack).
fn containing<'a>(mounts: &'a [Mount], path: &str) -> Option<&'a Mount> {
    let mut best: Option<&Mount> = None;
    for m in mounts {
        if at_or_below(path, &m.point) && best.is_none_or(|b| m.point.len() >= b.point.len()) {
            best = Some(m);
        }
    }
    best
}

/// `path` (at or below `m`'s mount point) as a path inside `m`'s file
/// system: its root there, then the rest.
fn inside(m: &Mount, path: &str) -> String {
    let rest = if m.point == "/" {
        path
    } else {
        &path[m.point.len()..]
    };
    let joined = format!("{}{rest}", m.root.trim_end_matches('/'));
    if joined.is_empty() {
        "/".to_string()
    } else {
        joined
    }
}

/// A file's identity and class as `fstat` gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::admin) struct Meta {
    pub ino: u64,
    pub mode: u32,
    pub uid: u32,
    pub nlink: u32,
}

/// The frozen objects placed in their file systems — `(device, path inside
/// it, how)`, by PID 1's mounts — and the devices that hold code (a
/// subtree's or a prefix's), as the kernel's marks are.
#[derive(Debug, Default)]
pub(in crate::admin) struct Marks {
    marks: Vec<((u32, u32), String, Freeze)>,
    content: Vec<(u32, u32)>,
    /// The canonical paths of the subtrees and prefixes, by device: where a
    /// file's other names are looked for.
    roots: Vec<((u32, u32), String)>,
}

impl Marks {
    /// [`FROZEN`] placed by PID 1's `mounts`, each path made canonical by
    /// `canon` (`None`: it does not exist — no mark, as the kernel's).
    pub(in crate::admin) fn place(
        mounts: &[Mount],
        canon: &dyn Fn(&str) -> Option<String>,
    ) -> Self {
        let mut out = Marks::default();
        for (p, how) in FROZEN {
            let Some(c) = canon(p) else {
                continue;
            };
            let Some(m) = containing(mounts, &c) else {
                continue;
            };
            out.marks.push((m.dev, inside(m, &c), *how));
            if matches!(how, Freeze::Subtree | Freeze::Code) {
                if !out.content.contains(&m.dev) {
                    out.content.push(m.dev);
                }
                out.roots.push((m.dev, c));
            }
        }
        out
    }

    /// Whether the file `f` (a path inside the file system of `dev`, whose
    /// last name is `name`), of `meta`, is frozen: below a subtree, the
    /// object itself, code below a prefix, or — another of its names
    /// unknown — a root-owned regular file with several names on a device
    /// that holds code (the kernel's inode rule).
    fn frozen(&self, dev: (u32, u32), f: &str, name: &str, meta: &Meta) -> bool {
        let (l, p, k) = common::window_tree::name_words_from_end(name.as_bytes());
        let code = common::window_tree::code_object(
            meta.mode as u16,
            meta.uid,
            common::window_tree::code_name_tail(l, p, k),
        );
        let marked = self.marks.iter().any(|(d, i, how)| {
            *d == dev
                && match how {
                    Freeze::Subtree => at_or_below(f, i),
                    Freeze::SelfOnly => f == i,
                    Freeze::Code => code && at_or_below(f, i),
                }
        });
        marked
            || common::window_tree::inode_rule_refuses(
                common::wire::FS_OP_SHARED_MAP,
                false,
                meta.nlink,
                meta.mode as u16,
                meta.uid,
                self.content.contains(&dev),
            )
    }

    fn holds_code(&self, dev: (u32, u32)) -> bool {
        self.content.contains(&dev)
    }

    /// The frozen roots on `dev` (host paths): where an inode of it that
    /// its path no longer places may still have a frozen name.
    fn roots_on(&self, dev: (u32, u32)) -> Vec<String> {
        self.roots
            .iter()
            .filter(|(d, _)| *d == dev)
            .map(|(_, p)| p.clone())
            .collect()
    }

    /// Whether the file at the host path `p` (on `dev`, placed by PID 1's
    /// `mounts`), of `meta`, is frozen.
    fn frozen_at(&self, mounts: &[Mount], dev: (u32, u32), p: &str, meta: &Meta) -> bool {
        let name = p.rsplit('/').next().unwrap_or("");
        containing(mounts, p).is_some_and(|m| self.frozen(dev, &inside(m, p), name, meta))
    }
}

/// A writable shared mapping of a file (`/proc/<pid>/maps`: `w` and `s`
/// in its permissions, a path): its device (hexadecimal there), inode
/// number, path, and whether the path is shown deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SharedMap {
    dev: (u32, u32),
    ino: u64,
    path: String,
    deleted: bool,
}

fn parse_map(line: &str) -> Option<SharedMap> {
    let mut rest = line;
    let mut field = || {
        rest = rest.trim_start_matches(' ');
        let (f, r) = rest.split_once(' ').unwrap_or((rest, ""));
        rest = r;
        f
    };
    let _range = field();
    let perms = field().as_bytes();
    let _offset = field();
    let dev = field();
    let ino = field();
    if perms.len() < 4 || perms[1] != b'w' || perms[3] != b's' {
        return None;
    }
    let path = rest.trim_start_matches(' ');
    if !path.starts_with('/') {
        return None;
    }
    let (path, deleted) = match path.strip_suffix(" (deleted)") {
        Some(p) => (p, true),
        None => (path, false),
    };
    let (ma, mi) = dev.split_once(':')?;
    Some(SharedMap {
        dev: (
            u32::from_str_radix(ma, 16).ok()?,
            u32::from_str_radix(mi, 16).ok()?,
        ),
        ino: ino.parse().ok()?,
        path: unescape(path),
        deleted,
    })
}

/// What [`scan`] reads of the host (the tests' fakes).
pub(in crate::admin) trait HoldsHost {
    /// The next process id above `after` that `/proc` lists now — read as
    /// one stream in its order (ascending ids), so that a process forked
    /// meanwhile, its id above every id given before (no wrap), is still
    /// given; `Err` when `/proc` cannot be read on.
    fn next_pid(&self, after: u32) -> Option<std::result::Result<u32, String>>;
    /// `/proc/<pid>/maps`: `Ok(None)` when the process is gone, `Ok(Some)`
    /// empty for a kernel thread, a zombie, or a group whose leader exited.
    fn maps(&self, pid: u32) -> std::result::Result<Option<String>, String>;
    /// The threads of `pid` but its leader (`/proc/<pid>/task`).
    fn threads(&self, pid: u32) -> Vec<u32>;
    /// `/proc/<pid>/task/<tid>/maps`, as [`HoldsHost::maps`].
    fn thread_maps(&self, pid: u32, tid: u32) -> std::result::Result<Option<String>, String>;
    /// The mount namespace of `pid` (`/proc/<pid>/ns/mnt`, a thread's when
    /// its leader exited); `None` when it cannot be told (gone).
    fn mnt_ns(&self, pid: u32) -> Option<String>;
    /// `/proc/<pid>/mountinfo` (a thread's when its leader exited):
    /// `Ok(None)` when the process is gone, `Err` when it cannot be read.
    fn mountinfo(&self, pid: u32) -> std::result::Result<Option<String>, String>;
    /// The file at `path` beneath `pid`'s root, no symbolic link followed.
    fn stat(&self, pid: u32, path: &str) -> Option<Meta>;
    /// The names of the inode `ino` below the directories `roots` (host
    /// paths, beneath PID 1's root, no mount crossed nor link followed);
    /// `Err` when they could not all be read.
    fn find(&self, roots: &[String], ino: u64) -> std::result::Result<Vec<(String, Meta)>, String>;
    /// What `pid` runs, for the record.
    fn exe(&self, pid: u32) -> String;
}

/// The frozen name of the inode `ino` on `dev`, looked for below the frozen
/// roots of that device — a mapping its path no longer places (deleted,
/// renamed, on another mount): frozen when one of its names is.
fn by_inode(
    dev: (u32, u32),
    ino: u64,
    pid1: &[Mount],
    marks: &Marks,
    host: &dyn HoldsHost,
) -> Option<String> {
    match host.find(&marks.roots_on(dev), ino) {
        Ok(names) => names
            .into_iter()
            .find(|(p, meta)| marks.frozen_at(pid1, dev, p, meta))
            .map(|(p, _)| format!("(by its inode, the frozen {p})")),
        Err(e) => Some(format!("(its inode's names not all read: {e})")),
    }
}

/// Why the writable shared mapping `map`, seen through `mounts` (the
/// holder's, `view` the pid whose root resolves its paths), holds the
/// frozen code — `None` when it does not: it is placed outside the marks,
/// or on a device that holds no code. One that cannot be placed on a
/// device that holds code holds it (fails closed: a name shown deleted may
/// be one of several, a path that no longer names it hides where it is).
fn holds(
    map: &SharedMap,
    mounts: &[Mount],
    view: u32,
    pid1: &[Mount],
    marks: &Marks,
    host: &dyn HoldsHost,
) -> Option<String> {
    let name = map.path.rsplit('/').next().unwrap_or("");
    let m = containing(mounts, &map.path);
    if let Some(m) = m.filter(|m| m.fstype == "overlay") {
        // a writable mapping is of its upper layer's file (copied up when
        // opened for writing): placed there, on the host
        let upper = m
            .superopts
            .split(',')
            .find_map(|o| o.strip_prefix("upperdir="))
            .map(unescape)
            .filter(|u| u.starts_with('/'));
        let Some(upper) = upper else {
            return Some(
                "through an overlay whose upper layer is not an absolute path".to_string(),
            );
        };
        let Some(u) = containing(pid1, &upper) else {
            return Some(format!(
                "through an overlay: its upper layer {upper} on no mount"
            ));
        };
        if !marks.holds_code(u.dev) {
            return None;
        }
        let rest = if m.point == "/" {
            map.path.as_str()
        } else {
            &map.path[m.point.len()..]
        };
        let real = format!("{}{rest}", upper.trim_end_matches('/'));
        // the file its upper path names now is judged whatever its inode
        // number (an overlay may show its own: `xino`, 6.9's maps); a
        // different number and no frozen file there: looked for by it
        if let Some(meta) = host.stat(1, &real).filter(|_| !map.deleted) {
            if marks.frozen(u.dev, &inside(u, &real), name, &meta) {
                return Some(format!(
                    "(the frozen {real}, through the overlay at {})",
                    m.point
                ));
            }
            if meta.ino == map.ino {
                return None;
            }
        }
        return by_inode(u.dev, map.ino, pid1, marks, host)
            .map(|w| format!("through the overlay at {} {w}", m.point));
    }
    if !marks.holds_code(map.dev) {
        return None;
    }
    if let Some(m) = m.filter(|m| m.dev == map.dev && !map.deleted) {
        if let Some(meta) = host.stat(view, &map.path).filter(|x| x.ino == map.ino) {
            let f = inside(m, &map.path);
            return marks
                .frozen(map.dev, &f, name, &meta)
                .then(|| format!("(frozen: {f})"));
        }
    }
    by_inode(map.dev, map.ino, pid1, marks, host)
}

/// How many times the threads of a group whose leader exited are listed
/// again before its mappings count as unread.
const THREAD_TRIES: usize = 3;

/// The most findings named.
const FINDINGS_MAX: usize = 4;

/// The mappings of `pid`: its own, or — its leader exited, the group alive
/// (`/proc/<pid>/maps` then reads empty) — those of one of its threads.
/// `Ok(None)`: gone, or nothing mapped (a kernel thread, a zombie).
fn mappings_of(host: &dyn HoldsHost, pid: u32) -> std::result::Result<Option<String>, String> {
    match host.maps(pid)? {
        Some(t) if !t.is_empty() => return Ok(Some(t)),
        None => return Ok(None),
        Some(_) => {}
    }
    for _ in 0..THREAD_TRIES {
        let tids = host.threads(pid);
        if tids.is_empty() {
            return Ok(None);
        }
        for tid in tids {
            if let Some(t) = host.thread_maps(pid, tid)?.filter(|t| !t.is_empty()) {
                return Ok(Some(t));
            }
        }
    }
    Err("its leader exited and its threads' mappings could not be read".to_string())
}

/// The writable shared mappings of the frozen code in every process
/// (`host`), PID 1's `mounts` and the window's `marks`: the processes read,
/// and each mapping found or process left unread, named (at most
/// [`FINDINGS_MAX`]). One stream over `/proc`, in its order: while the
/// grant is pending no outsider can map the frozen code anew, so a holder
/// can only hand its mapping to a child, whose id is above every id read
/// so far — read in turn (a wrap of the ids is the caller's to rule out).
/// `progress` is set to each pid as it is read.
pub(in crate::admin) fn scan(
    host: &dyn HoldsHost,
    pid1: &[Mount],
    marks: &Marks,
    held: &[String],
    progress: &std::sync::atomic::AtomicU32,
) -> (usize, Vec<String>) {
    let mut read = 0usize;
    let mut found = Vec::new();
    let mut after = 0u32;
    let pid1_ns = host.mnt_ns(1);
    // the mount namespaces whose overlays were looked at (PID 1's by the
    // caller)
    let mut namespaces: std::collections::HashSet<String> = pid1_ns.iter().cloned().collect();
    while let Some(next) = host.next_pid(after) {
        let pid = match next {
            Ok(p) => p,
            Err(e) => {
                found.push(format!("/proc not read to its end: {e}"));
                break;
            }
        };
        after = pid;
        progress.store(pid, std::sync::atomic::Ordering::Relaxed);
        // a namespace of its own: its overlays looked at, its mappings
        // placed in its mounts; none told (its namespace unreadable): its
        // mappings placed in PID 1's, each by its inode where its path
        // there is another file — never left unread
        let ns = host.mnt_ns(pid);
        let own_ns = ns.is_some() && ns != pid1_ns;
        if let Some(n) = ns.filter(|_| own_ns) {
            if namespaces.insert(n) {
                match host.mountinfo(pid) {
                    Ok(Some(t)) => {
                        for f in overlays_on_held(&parse_mountinfo(&t), held) {
                            found.push(format!("pid {pid}'s mount namespace: {f}"));
                        }
                    }
                    Ok(None) => {}
                    Err(e) => found.push(format!("pid {pid}'s mount namespace: {e}")),
                }
                if found.len() >= FINDINGS_MAX {
                    break;
                }
            }
        }
        let text = match mappings_of(host, pid) {
            Ok(Some(t)) => t,
            Ok(None) => continue,
            Err(e) => {
                found.push(format!("pid {pid} ({}): {e}", host.exe(pid)));
                if found.len() >= FINDINGS_MAX {
                    break;
                }
                continue;
            }
        };
        read += 1;
        let mut own: Option<std::result::Result<Option<Vec<Mount>>, String>> = None;
        for line in text.lines() {
            let Some(map) = parse_map(line) else {
                continue;
            };
            let (mounts, view): (&[Mount], u32) = if own_ns {
                match own.get_or_insert_with(|| {
                    host.mountinfo(pid).map(|t| t.map(|t| parse_mountinfo(&t)))
                }) {
                    Ok(Some(m)) => (m.as_slice(), pid),
                    // gone meanwhile: it holds nothing now
                    Ok(None) => break,
                    Err(e) => {
                        found.push(format!("pid {pid} ({}): {e}", host.exe(pid)));
                        break;
                    }
                }
            } else {
                (pid1, 1)
            };
            if let Some(why) = holds(&map, mounts, view, pid1, marks, host) {
                found.push(format!(
                    "pid {pid} ({}) maps {} {why}",
                    host.exe(pid),
                    map.path
                ));
                break;
            }
        }
        if found.len() >= FINDINGS_MAX {
            break;
        }
    }
    (read, found)
}

/// What the grant reads of the host here.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(in crate::admin) struct HoldsReport {
    /// [`covers`]' findings.
    pub covers: Vec<String>,
    /// [`scan`]'s findings (and a scan that could not be trusted whole).
    pub mappings: Vec<String>,
    /// The processes read.
    pub processes: usize,
    /// How long it took.
    pub millis: u64,
}

/// How long the scan may take before the grant is refused: a process whose
/// mappings do not answer (a fault stalled on a FUSE file), or processes
/// that keep appearing ahead of it.
const SCAN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// The reserved low process ids (`RESERVED_PIDS`): a wrap starts above them.
const RESERVED_PIDS: u64 = 300;

/// The pid counters a wrap is ruled out by: the processes and threads
/// forked since boot (`/proc/stat`), the last id given, the largest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::admin) struct PidCounters {
    pub forks: u64,
    pub last: u64,
    pub max: u64,
}

/// Whether the ids may have wrapped between `a` and `b` (the scan's start
/// and end): the last id went down, or as many ids were given as there are.
pub(in crate::admin) fn may_have_wrapped(a: PidCounters, b: PidCounters) -> bool {
    b.last < a.last || b.forks.saturating_sub(a.forks) >= a.max.saturating_sub(RESERVED_PIDS)
}

fn pid_counters() -> Option<PidCounters> {
    let text = |p: &str| antitamper_bpf::kernel_roots::read_text(p).ok();
    let forks = text("/proc/stat")?
        .lines()
        .find_map(|l| l.strip_prefix("processes ")?.trim().parse().ok())?;
    let last = text("/proc/sys/kernel/ns_last_pid")?.trim().parse().ok()?;
    let max = text("/proc/sys/kernel/pid_max")?.trim().parse().ok()?;
    Some(PidCounters { forks, last, max })
}

/// A directory stream (`readdir`) over `/proc`, opened anew beneath the
/// root the agent's start anchored.
struct ProcStream(std::ptr::NonNull<libc::DIR>);

impl ProcStream {
    fn open() -> std::result::Result<Self, String> {
        use std::os::fd::IntoRawFd;
        // the anchored root opened anew: a new open description of it,
        // with its own offset
        let fd = antitamper_bpf::kernel_roots::open(
            "/proc",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
        .map_err(|e| format!("/proc: {e}"))?
        .into_raw_fd();
        // SAFETY: `fd` is this call's own; on success the stream owns it
        let dir = unsafe { libc::fdopendir(fd) };
        match std::ptr::NonNull::new(dir) {
            Some(d) => Ok(ProcStream(d)),
            None => {
                let e = std::io::Error::last_os_error();
                // SAFETY: not taken by a stream
                unsafe { libc::close(fd) };
                Err(format!("/proc: {e}"))
            }
        }
    }

    /// The next process id, `None` at the end.
    fn next(&mut self) -> Option<std::result::Result<u32, String>> {
        loop {
            // SAFETY: `errno` is this thread's
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: an open stream this value owns
            let ent = unsafe { libc::readdir(self.0.as_ptr()) };
            if ent.is_null() {
                let e = std::io::Error::last_os_error();
                return (e.raw_os_error() != Some(0)).then(|| Err(format!("/proc: {e}")));
            }
            // SAFETY: a NUL-terminated name in the entry `readdir` gave
            let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
            if let Some(pid) = name.to_str().ok().and_then(|n| n.parse::<u32>().ok()) {
                return Some(Ok(pid));
            }
        }
    }
}

impl Drop for ProcStream {
    fn drop(&mut self) {
        // SAFETY: the stream this value owns, closed once
        unsafe { libc::closedir(self.0.as_ptr()) };
    }
}

/// This host's [`HoldsHost`]: `/proc`, read beneath the agent's anchored
/// view (`antitamper_bpf::kernel_roots`); a file beneath a process's root
/// opened one name at a time, no symbolic link followed.
struct ProcHolds {
    stream: std::cell::RefCell<Option<ProcStream>>,
}

/// A text of a process's `/proc` entry, beneath the anchored view:
/// `Ok(None)` when the process is gone (`ENOENT`, `ESRCH`); any other
/// failure is the caller's to refuse on.
fn proc_text(path: &str) -> std::io::Result<Option<String>> {
    match antitamper_bpf::kernel_roots::read_all(path) {
        Ok(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ESRCH) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// A read of `/proc/<…>/maps`: gone is `Ok(None)`.
fn read_maps(path: &str) -> std::result::Result<Option<String>, String> {
    proc_text(path).map_err(|e| format!("its mappings unread: {e}"))
}

impl HoldsHost for ProcHolds {
    fn next_pid(&self, after: u32) -> Option<std::result::Result<u32, String>> {
        let mut s = self.stream.borrow_mut();
        if s.is_none() {
            match ProcStream::open() {
                Ok(o) => *s = Some(o),
                Err(e) => return Some(Err(e)),
            }
        }
        let st = s.as_mut()?;
        loop {
            match st.next()? {
                Ok(p) if p <= after => continue,
                other => return Some(other),
            }
        }
    }

    fn maps(&self, pid: u32) -> std::result::Result<Option<String>, String> {
        read_maps(&format!("/proc/{pid}/maps"))
    }

    fn threads(&self, pid: u32) -> Vec<u32> {
        antitamper_bpf::kernel_roots::read_dir(format!("/proc/{pid}/task"))
            .map(|names| {
                names
                    .iter()
                    .filter_map(|n| n.to_str()?.parse().ok())
                    .filter(|t| *t != pid)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn thread_maps(&self, pid: u32, tid: u32) -> std::result::Result<Option<String>, String> {
        read_maps(&format!("/proc/{pid}/task/{tid}/maps"))
    }

    fn mnt_ns(&self, pid: u32) -> Option<String> {
        let ns = |p: String| {
            antitamper_bpf::kernel_roots::read_link(p)
                .ok()
                .map(|l| l.display().to_string())
        };
        // a leader that exited has no namespace left: a thread's
        ns(format!("/proc/{pid}/ns/mnt")).or_else(|| {
            self.threads(pid)
                .into_iter()
                .find_map(|t| ns(format!("/proc/{pid}/task/{t}/ns/mnt")))
        })
    }

    fn mountinfo(&self, pid: u32) -> std::result::Result<Option<String>, String> {
        let leader = proc_text(&format!("/proc/{pid}/mountinfo"));
        if let Ok(Some(t)) = &leader {
            if !t.is_empty() {
                return Ok(Some(t.clone()));
            }
        }
        // a leader that exited has no namespace left (EINVAL): a thread's
        for t in self.threads(pid) {
            if let Ok(Some(m)) = proc_text(&format!("/proc/{pid}/task/{t}/mountinfo")) {
                if !m.is_empty() {
                    return Ok(Some(m));
                }
            }
        }
        leader.map_err(|e| format!("its mounts unread: {e}"))
    }

    fn stat(&self, pid: u32, path: &str) -> Option<Meta> {
        let f = open_beneath(pid, path, libc::O_PATH | libc::O_NOFOLLOW).ok()?;
        fstat(&f)
    }

    fn find(&self, roots: &[String], ino: u64) -> std::result::Result<Vec<(String, Meta)>, String> {
        let mut roots: Vec<&String> = roots.iter().collect();
        roots.sort();
        roots.dedup();
        let mut kept: Vec<&String> = Vec::new();
        for r in roots {
            if !kept.iter().any(|k| at_or_below(r, k)) {
                kept.push(r);
            }
        }
        let mut out = Vec::new();
        let mut budget = FIND_MAX;
        for r in kept {
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
            let d = match open_beneath(1, r, flags) {
                Ok(d) => d,
                // no directory there on this host (a link to another root,
                // searched as itself): nothing below it
                Err(e) if nothing_there(&e) => continue,
                Err(e) => return Err(format!("{r}: {e}")),
            };
            let dev = fstat_raw(&d)
                .ok_or_else(|| format!("{r}: not read"))?
                .st_dev;
            find_in(
                &d,
                r.trim_end_matches('/'),
                dev,
                ino,
                0,
                &mut budget,
                &mut out,
            )?;
        }
        Ok(out)
    }

    fn exe(&self, pid: u32) -> String {
        antitamper_bpf::kernel_roots::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "?".to_string())
    }
}

/// The file at `path` (absolute) beneath `pid`'s root
/// (`/proc/<pid>/root`, under the anchored `/proc`), opened one name at a
/// time, its last with `flags` (with `O_PATH` or not) and the others with
/// `O_PATH | O_NOFOLLOW` — a symbolic link anywhere is not followed (a
/// path `maps` gives has none: one there now names another file), mounts
/// crossed.
fn open_beneath(pid: u32, path: &str, flags: i32) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::AsRawFd;
    let mut cur: std::os::fd::OwnedFd = antitamper_bpf::kernel_roots::open(
        format!("/proc/{pid}/root"),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )?
    .into();
    let names: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    for (i, name) in names.iter().enumerate() {
        if *name == "." || *name == ".." {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let last = i + 1 == names.len();
        let f = if last {
            flags
        } else {
            libc::O_PATH | libc::O_NOFOLLOW
        };
        let c = std::ffi::CString::new(*name)
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        cur = openat(cur.as_raw_fd(), &c, f)?;
    }
    if names.is_empty() && flags & libc::O_PATH == 0 {
        cur = openat(cur.as_raw_fd(), c".", flags & !libc::O_NOFOLLOW)?;
    }
    Ok(cur)
}

/// `openat(dir, name, flags | O_CLOEXEC)`.
fn openat(dir: i32, name: &std::ffi::CStr, flags: i32) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a new descriptor the kernel gave this call alone.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// A failure that says the name holds no directory to search now: gone
/// (`ENOENT`), or not a directory (`ENOTDIR`, a symbolic link: `ELOOP`).
/// Any other leaves names unread: the search's caller refuses on it.
fn nothing_there(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
    )
}

fn fstat_raw(f: &std::os::fd::OwnedFd) -> Option<libc::stat> {
    use std::os::fd::AsRawFd;
    // SAFETY: `stat` is plain old data, valid when zeroed, and written by
    // the call on success.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a descriptor the caller owns, a stat buffer this call owns.
    (unsafe { libc::fstat(f.as_raw_fd(), &mut st) } == 0).then_some(st)
}

fn meta_of(st: &libc::stat) -> Meta {
    Meta {
        ino: st.st_ino,
        mode: st.st_mode,
        uid: st.st_uid,
        // `nlink_t` is 64 bits on x86_64, 32 on aarch64; past `u32`: several
        nlink: u32::try_from(st.st_nlink).unwrap_or(u32::MAX),
    }
}

fn fstat(f: &std::os::fd::OwnedFd) -> Option<Meta> {
    fstat_raw(f).map(|st| meta_of(&st))
}

/// The most names [`ProcHolds::find`] reads before it gives up (the grant
/// refused: not all read).
const FIND_MAX: usize = 4_000_000;

/// The deepest directory [`find_in`] descends to.
const FIND_DEPTH: usize = 64;

/// The names in the directory `dir` (`.` and `..` left out).
fn dir_names(dir: &std::os::fd::OwnedFd) -> std::io::Result<Vec<std::ffi::CString>> {
    use std::os::fd::AsRawFd;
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
        let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            out.push(name.to_owned());
        }
    };
    // SAFETY: the stream of this call, closed once.
    unsafe { libc::closedir(d) };
    r.map(|()| out)
}

/// The regular files of inode `ino` below the directory `dir` (at `path`,
/// on `dev`): no mount crossed, no link followed, at most `budget` names.
fn find_in(
    dir: &std::os::fd::OwnedFd,
    path: &str,
    dev: u64,
    ino: u64,
    depth: usize,
    budget: &mut usize,
    out: &mut Vec<(String, Meta)>,
) -> std::result::Result<(), String> {
    use std::os::fd::AsRawFd;
    if depth > FIND_DEPTH {
        return Err(format!("{path}: deeper than {FIND_DEPTH} directories"));
    }
    let names = dir_names(dir).map_err(|e| format!("{path}: {e}"))?;
    for name in names {
        if *budget == 0 {
            return Err(format!("more than {FIND_MAX} names"));
        }
        *budget -= 1;
        // SAFETY: `stat` is plain old data, valid when zeroed, and written
        // by the call on success.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the caller's directory, a NUL-terminated name, a buffer
        // this call owns.
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let e = std::io::Error::last_os_error();
            if nothing_there(&e) {
                // gone meanwhile
                continue;
            }
            return Err(format!("{path}/{}: {e}", name.to_string_lossy()));
        }
        let child = format!("{path}/{}", name.to_string_lossy());
        match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR if st.st_dev == dev => {
                let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
                let d = match openat(dir.as_raw_fd(), &name, flags) {
                    Ok(d) => d,
                    // replaced meanwhile by a name that is no directory
                    Err(e) if nothing_there(&e) => continue,
                    Err(e) => return Err(format!("{child}: {e}")),
                };
                find_in(&d, &child, dev, ino, depth + 1, budget, out)?;
            }
            libc::S_IFREG if st.st_ino == ino => out.push((child, meta_of(&st))),
            _ => {}
        }
    }
    Ok(())
}

/// The grant's check of this host: PID 1's mounts, the covers, then — none
/// found — the scan, on a helper thread waited for at most
/// [`SCAN_DEADLINE`], between two reads of the pid counters.
pub(in crate::admin) fn check() -> HoldsReport {
    let t0 = std::time::Instant::now();
    let millis =
        |t0: std::time::Instant| u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    let canon = |p: &str| {
        std::fs::canonicalize(p)
            .ok()
            .map(|c| c.display().to_string())
    };
    let pid1 = match proc_text("/proc/1/mountinfo") {
        Ok(Some(t)) => parse_mountinfo(&t),
        unread => {
            let e = match unread {
                Err(e) => e.to_string(),
                _ => "gone".to_string(),
            };
            return HoldsReport {
                covers: vec![format!(
                    "PID 1's mounts unread ({e}): nothing beneath them can be checked"
                )],
                ..HoldsReport::default()
            };
        }
    };
    let held = held_paths(&canon);
    let mut covers = covers(&pid1, &held);
    covers.extend(overlays_on_held(&pid1, &held));
    if !covers.is_empty() {
        return HoldsReport {
            covers,
            millis: millis(t0),
            ..HoldsReport::default()
        };
    }
    let marks = Marks::place(&pid1, &canon);
    let Some(before) = pid_counters() else {
        return HoldsReport {
            mappings: vec![
                "the pid counters unread: a wrap of the ids could not be ruled out".to_string(),
            ],
            millis: millis(t0),
            ..HoldsReport::default()
        };
    };
    let progress = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (tx, rx) = std::sync::mpsc::channel();
    let at = progress.clone();
    let spawned = std::thread::Builder::new()
        .name("nn-grant-scan".to_string())
        .spawn(move || {
            // the core's set, as every thread the core starts: every
            // process's mappings and root are read (a set that could not
            // be taken is signed; a mapping then left unread is named)
            nn_linux::caps::restore_core();
            let host = ProcHolds {
                stream: std::cell::RefCell::new(None),
            };
            let _ = tx.send(scan(&host, &pid1, &marks, &held, &at));
        });
    if let Err(e) = spawned {
        return HoldsReport {
            mappings: vec![format!("the scan not started: {e}")],
            millis: millis(t0),
            ..HoldsReport::default()
        };
    }
    let (processes, mut mappings) = match rx.recv_timeout(SCAN_DEADLINE) {
        Ok(r) => r,
        Err(_) => (
            0,
            vec![format!(
                "the scan did not end within {} s (at pid {}): a process whose mappings do not \
                 answer, or processes appearing ahead of it",
                SCAN_DEADLINE.as_secs(),
                progress.load(std::sync::atomic::Ordering::Relaxed)
            )],
        ),
    };
    if mappings.is_empty() {
        match pid_counters() {
            Some(after) if !may_have_wrapped(before, after) => {}
            Some(after) => mappings.push(format!(
                "the process ids may have wrapped during the scan ({} forks, last id {} then {}, \
                 at most {}): a holder may have moved below it",
                after.forks.saturating_sub(before.forks),
                before.last,
                after.last,
                before.max
            )),
            None => mappings.push("the pid counters unread after the scan".to_string()),
        }
    }
    HoldsReport {
        covers: Vec::new(),
        mappings,
        processes,
        millis: millis(t0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const PID1: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:21 / /run rw,nosuid shared:5 - tmpfs tmpfs rw,mode=755
24 22 8:2 / /boot rw,relatime shared:6 - ext4 /dev/sda2 rw
25 22 8:3 / /var rw,relatime shared:7 - ext4 /dev/sda3 rw
";

    fn canon(p: &str) -> Option<String> {
        // a merged-/usr host: the /lib* and /*bin names are links
        Some(match p {
            "/bin" | "/sbin" | "/lib" | "/lib64" => format!("/usr{p}"),
            _ => p.to_string(),
        })
    }

    #[test]
    fn mountinfo_lines_are_read_with_their_escapes() {
        let m = parse_mountinfo(
            "40 22 0:50 /a\\040b /mnt/x\\040y rw shared:9 master:2 - overlay overlay rw,upperdir=/u,workdir=/w\n\
             bad line\n",
        );
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].point, "/mnt/x y");
        assert_eq!(m[0].root, "/a b");
        assert_eq!((m[0].id, m[0].dev), (40, (0, 50)));
        assert_eq!(m[0].fstype, "overlay");
        assert!(m[0].superopts.contains("upperdir=/u"));
    }

    /// Lot 2.8e (A1): a mount on or below a frozen subtree (by its
    /// canonical path too) or a path the pre-grant check reads is a cover;
    /// one above them (`/usr`, `/var`, `/boot` of their own) is a layout.
    #[test]
    fn a_cover_on_or_below_a_frozen_or_checked_path_is_named_and_a_layout_is_not() {
        let held = held_paths(&canon);
        let at = |point: &str| Mount {
            id: 99,
            dev: (0, 77),
            root: "/".into(),
            point: point.into(),
            fstype: "tmpfs".into(),
            superopts: String::new(),
        };
        for p in [
            "/etc/apt/apt.conf.d",
            "/etc/apt/apt.conf.d/99x",
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib",
            "/usr/bin/x",
            "/etc/ld.so.preload",
            "/etc/perl",
            "/etc/python3.12",
            "/usr/lib/python3/dist-packages",
            "/usr/local/lib/python3.12/dist-packages",
            "/var/lib/dpkg/info",
            "/run/systemd/system.conf.d",
        ] {
            assert_eq!(covers(&[at(p)], &held).len(), 1, "{p}");
        }
        for p in [
            "/",
            "/usr",
            "/var",
            "/boot",
            "/boot/efi",
            "/opt",
            "/usr/local",
            "/etc",
            "/run",
            "/run/user/1000",
            "/var/lib/docker",
            "/home",
            "/etc/apt",
            "/snap/core/1",
            "/etc/perlx",
            "/etc/python2.7",
        ] {
            assert!(covers(&[at(p)], &held).is_empty(), "{p}");
        }
        let named = covers(&[at("/etc/apt/apt.conf.d")], &held);
        assert!(
            named[0].contains("tmpfs") && named[0].contains("mount 99"),
            "{named:?}"
        );
    }

    /// A host: each process's mappings (`None`: unreadable), its own
    /// mounts, its threads' mappings, the files beneath its root — and, as
    /// a process is read, what happens meanwhile (`then`: a pid exits, a
    /// pid appears with these mappings).
    #[derive(Default)]
    struct Fake {
        maps: std::cell::RefCell<std::collections::BTreeMap<u32, Option<String>>>,
        own: HashMap<u32, String>,
        threads: HashMap<u32, Vec<(u32, String)>>,
        files: HashMap<(u32, String), Meta>,
        then: HashMap<u32, (u32, u32, String)>,
        // its namespace not told; its mounts unread
        no_ns: std::collections::HashSet<u32>,
        unread_mounts: std::collections::HashSet<u32>,
    }

    impl HoldsHost for Fake {
        fn next_pid(&self, after: u32) -> Option<std::result::Result<u32, String>> {
            let m = self.maps.borrow();
            m.range(after + 1..).next().map(|(p, _)| Ok(*p))
        }
        fn maps(&self, pid: u32) -> std::result::Result<Option<String>, String> {
            let got = match self.maps.borrow().get(&pid) {
                None => Ok(None),
                Some(None) => Err("its mappings unread: EACCES".to_string()),
                Some(Some(t)) => Ok(Some(t.clone())),
            };
            // what happens while it is read: it forks, then exits
            if let Some((gone, child, text)) = self.then.get(&pid) {
                let mut m = self.maps.borrow_mut();
                m.insert(*child, Some(text.clone()));
                m.remove(gone);
            }
            got
        }
        fn threads(&self, pid: u32) -> Vec<u32> {
            self.threads
                .get(&pid)
                .map(|t| t.iter().map(|(tid, _)| *tid).collect())
                .unwrap_or_default()
        }
        fn thread_maps(&self, pid: u32, tid: u32) -> std::result::Result<Option<String>, String> {
            Ok(self
                .threads
                .get(&pid)
                .and_then(|t| t.iter().find(|(x, _)| *x == tid))
                .map(|(_, m)| m.clone()))
        }
        fn mnt_ns(&self, pid: u32) -> Option<String> {
            if self.no_ns.contains(&pid) {
                return None;
            }
            Some(if self.own.contains_key(&pid) {
                format!("mnt:[{pid}]")
            } else {
                "mnt:[1]".to_string()
            })
        }
        fn mountinfo(&self, pid: u32) -> std::result::Result<Option<String>, String> {
            if self.unread_mounts.contains(&pid) {
                return Err("its mounts unread: EACCES".to_string());
            }
            Ok(Some(
                self.own
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| PID1.to_string()),
            ))
        }
        fn stat(&self, pid: u32, path: &str) -> Option<Meta> {
            self.files.get(&(pid, path.to_string())).copied()
        }
        fn find(
            &self,
            roots: &[String],
            ino: u64,
        ) -> std::result::Result<Vec<(String, Meta)>, String> {
            Ok(self
                .files
                .iter()
                .filter(|((pid, p), m)| {
                    *pid == 1 && m.ino == ino && roots.iter().any(|r| at_or_below(p, r))
                })
                .map(|((_, p), m)| (p.clone(), *m))
                .collect())
        }
        fn exe(&self, _pid: u32) -> String {
            "/usr/bin/x".into()
        }
    }

    fn meta(ino: u64, mode: u32, nlink: u32) -> Meta {
        Meta {
            ino,
            mode,
            uid: 0,
            nlink,
        }
    }

    fn line(dev: &str, ino: u64, path: &str) -> String {
        format!("7f0000000000-7f0000001000 rw-s 00000000 {dev} {ino}                      {path}\n")
    }

    fn host(lines: &[(u32, String)], files: &[((u32, &str), Meta)]) -> Fake {
        let mut maps: std::collections::BTreeMap<u32, Option<String>> = Default::default();
        for (pid, l) in lines {
            maps.entry(*pid)
                .or_insert_with(|| Some(String::new()))
                .as_mut()
                .unwrap()
                .push_str(l);
        }
        Fake {
            maps: std::cell::RefCell::new(maps),
            files: files
                .iter()
                .map(|((p, f), m)| ((*p, (*f).to_string()), *m))
                .collect(),
            ..Fake::default()
        }
    }

    fn run(f: &Fake) -> Vec<String> {
        let pid1 = parse_mountinfo(PID1);
        let marks = Marks::place(&pid1, &canon);
        scan(
            f,
            &pid1,
            &marks,
            &held_paths(&canon),
            &std::sync::atomic::AtomicU32::new(0),
        )
        .1
    }

    /// Lot 2.8e (A6): the scan cannot be outrun nor hidden from — a holder
    /// that forks and exits while the scan reads an earlier process leaves
    /// its mapping to a child above it, read in turn; a group whose leader
    /// exited (its `maps` empty) is read through a thread; a process whose
    /// mappings cannot be read is named, never taken for clean.
    #[test]
    fn a_holder_is_found_when_it_forks_ahead_hides_behind_a_thread_or_cannot_be_read() {
        let lib = |pid: u32| (pid, line("08:01", 42, "/usr/lib/nn-lab-d5/c123.so"));
        let files = [((1, "/usr/lib/nn-lab-d5/c123.so"), meta(42, 0o100644, 1))];
        // pid 900 holds it; while pid 100 is read, 900 forks 950 and exits
        let mut f = host(&[(100, String::new()), lib(900)], &files);
        f.then.insert(100, (900, 950, lib(950).1));
        let got = run(&f);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].starts_with("pid 950 "), "{got:?}");
        // the leader of 700 exited: its maps read empty, a thread's do not
        let mut f = host(&[(700, String::new())], &files);
        f.threads
            .insert(700, vec![(701, String::new()), (702, lib(702).1)]);
        let got = run(&f);
        assert!(got.len() == 1 && got[0].starts_with("pid 700 "), "{got:?}");
        // a zombie leader whose threads keep reading empty: unread, named
        let mut f = host(&[(710, String::new())], &files);
        f.threads.insert(710, vec![(711, String::new())]);
        let got = run(&f);
        assert!(
            got.len() == 1 && got[0].contains("could not be read"),
            "{got:?}"
        );
        // a kernel thread, a zombie: nothing mapped, nothing named
        let f = host(&[(2, String::new()), (3, String::new())], &files);
        assert!(run(&f).is_empty());
        // unreadable: named
        let f = host(&[lib(900)], &files);
        f.maps.borrow_mut().insert(800, None);
        let got = run(&f);
        assert!(
            got.iter()
                .any(|g| g.starts_with("pid 800 ") && g.contains("unread")),
            "{got:?}"
        );
        assert!(got.iter().any(|g| g.starts_with("pid 900 ")), "{got:?}");
    }

    /// Lot 2.8e (A6, the gates' fail-open pass): a process whose mount
    /// namespace cannot be told (a leader that exited, its threads unread)
    /// is still read — its mappings placed in PID 1's mounts, each checked
    /// by its inode — and a namespace whose mounts cannot be read is named,
    /// never taken for one without overlays.
    #[test]
    fn a_holder_whose_namespace_or_mounts_cannot_be_read_is_never_skipped() {
        let lib = |pid: u32| (pid, line("08:01", 42, "/usr/lib/nn-lab-d5/c123.so"));
        let files = [((1, "/usr/lib/nn-lab-d5/c123.so"), meta(42, 0o100644, 1))];
        // its namespace not told: its mapping judged all the same
        let mut f = host(&[lib(730)], &files);
        f.no_ns.insert(730);
        let got = run(&f);
        assert!(got.len() == 1 && got[0].starts_with("pid 730 "), "{got:?}");
        // the same file at another name in PID 1's view (another inode
        // there): found by its inode below the frozen directories
        let mut f = host(&[(731, line("08:01", 42, "/srv/c/c123.so"))], &files);
        f.no_ns.insert(731);
        f.files
            .insert((1, "/srv/c/c123.so".to_string()), meta(77, 0o100644, 1));
        let got = run(&f);
        assert!(
            got.len() == 1
                && got[0].contains("by its inode, the frozen /usr/lib/nn-lab-d5/c123.so"),
            "{got:?}"
        );
        // a namespace of its own whose mounts cannot be read: named twice —
        // its overlays not looked at, and the process's mappings not placed
        // (another process of that namespace may have had its mounts read)
        let mut f = host(&[lib(740)], &files);
        f.own.insert(740, PID1.to_string());
        f.unread_mounts.insert(740);
        let got = run(&f);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            got.iter().all(|g| g.contains("its mounts unread")),
            "{got:?}"
        );
        assert!(
            got.iter()
                .any(|g| g.starts_with("pid 740's mount namespace: ")),
            "{got:?}"
        );
        assert!(
            got.iter().any(|g| g.starts_with("pid 740 (/usr/bin/x): ")),
            "{got:?}"
        );
    }

    /// Lot 2.8e (the gates' fail-open pass): the search by inode passes over
    /// only a name gone or one that is no directory; any other failure
    /// leaves names unread and is returned (the grant refused on it), never
    /// taken for "no other name".
    #[test]
    fn the_search_by_inode_passes_over_only_what_is_not_there() {
        use std::os::unix::fs::MetadataExt;
        for e in [libc::ENOENT, libc::ENOTDIR, libc::ELOOP] {
            assert!(nothing_there(&std::io::Error::from_raw_os_error(e)), "{e}");
        }
        for e in [
            libc::EACCES,
            libc::EPERM,
            libc::EIO,
            libc::EMFILE,
            libc::ENOMEM,
            libc::EXDEV,
        ] {
            assert!(!nothing_there(&std::io::Error::from_raw_os_error(e)), "{e}");
        }
        assert!(!nothing_there(&std::io::Error::other("not anchored")));
        // the walk: a second name two directories down, found by its inode
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("a/b")).unwrap();
        std::fs::write(t.path().join("code.so"), b"x").unwrap();
        std::fs::hard_link(t.path().join("code.so"), t.path().join("a/b/alias")).unwrap();
        std::os::unix::fs::symlink("/nonexistent", t.path().join("a/link")).unwrap();
        let st = std::fs::metadata(t.path().join("code.so")).unwrap();
        let d: std::os::fd::OwnedFd = std::fs::File::open(t.path()).unwrap().into();
        let (mut budget, mut out) = (FIND_MAX, Vec::new());
        find_in(&d, "/t", st.dev(), st.ino(), 0, &mut budget, &mut out).unwrap();
        let mut names: Vec<&str> = out.iter().map(|(p, _)| p.as_str()).collect();
        names.sort();
        assert_eq!(names, ["/t/a/b/alias", "/t/code.so"]);
        assert!(out.iter().all(|(_, m)| m.nlink == 2));
    }

    /// Lot 2.8e (A6): a wrap of the process ids during the scan is ruled out
    /// by the pid counters, or the scan is not trusted.
    #[test]
    fn a_wrap_of_the_process_ids_during_the_scan_is_never_ruled_out_by_guess() {
        let at = |forks, last| PidCounters {
            forks,
            last,
            max: 32768,
        };
        assert!(!may_have_wrapped(at(1000, 5000), at(1400, 5390)));
        assert!(
            may_have_wrapped(at(1000, 32000), at(1100, 400)),
            "the last id went down"
        );
        assert!(
            may_have_wrapped(at(1000, 5000), at(1000 + 32468, 5001)),
            "every id given"
        );
        assert!(!may_have_wrapped(at(1000, 5000), at(1000 + 32467, 32767)));
    }

    /// Lot 2.8e (A6): a writable shared mapping of the frozen code taken
    /// before the window — by its path, by a hard link, by a bind of a
    /// frozen directory elsewhere, shown deleted — refuses the grant.
    #[test]
    fn a_writable_shared_mapping_of_the_frozen_code_is_found_by_every_name() {
        // by its path (C123c), a 0644 library below /usr/lib
        let f = host(
            &[(500, line("08:01", 42, "/usr/lib/nn-lab-d5/c123.so"))],
            &[((1, "/usr/lib/nn-lab-d5/c123.so"), meta(42, 0o100644, 1))],
        );
        assert_eq!(run(&f).len(), 1, "{:?}", run(&f));
        // a hard link of it in /root (several names: the inode rule)
        let f = host(
            &[(500, line("08:01", 42, "/root/alias"))],
            &[((1, "/root/alias"), meta(42, 0o100644, 2))],
        );
        assert_eq!(run(&f).len(), 1);
        // the same name shown deleted: found by its inode, still named in
        // /usr/lib
        let f = host(
            &[(500, line("08:01", 42, "/root/alias (deleted)"))],
            &[((1, "/usr/lib/nn-lab-d5/c123.so"), meta(42, 0o100644, 1))],
        );
        let got = run(&f);
        assert!(got.len() == 1 && got[0].contains("by its inode"), "{got:?}");
        // through a bind of /usr/lib elsewhere, in the holder's own
        // namespace: placed by the mount's root
        let mut f = host(
            &[(600, line("08:01", 43, "/mnt/x/libfoo.so.1"))],
            &[((600, "/mnt/x/libfoo.so.1"), meta(43, 0o100644, 1))],
        );
        f.own.insert(
            600,
            format!("{PID1}40 22 8:1 /usr/lib /mnt/x rw - ext4 /dev/sda1 rw\n"),
        );
        assert_eq!(run(&f).len(), 1, "{:?}", run(&f));
        // a code file below a prefix (/etc, 0755)
        let f = host(
            &[(500, line("08:01", 44, "/etc/kernel/postinst.d/x"))],
            &[((1, "/etc/kernel/postinst.d/x"), meta(44, 0o100755, 1))],
        );
        assert_eq!(run(&f).len(), 1);
        // a path that now names another file, the mapped one renamed in
        // /usr/lib before the window
        let f = host(
            &[(500, line("08:01", 45, "/usr/lib/y.so"))],
            &[
                ((1, "/usr/lib/y.so"), meta(46, 0o100644, 1)),
                ((1, "/usr/lib/y.so.1"), meta(45, 0o100644, 1)),
            ],
        );
        assert_eq!(run(&f).len(), 1);
        // … or out of the frozen code (to /root): nothing frozen is mapped
        let f = host(
            &[(500, line("08:01", 45, "/usr/lib/y.so"))],
            &[
                ((1, "/usr/lib/y.so"), meta(46, 0o100644, 1)),
                ((1, "/root/y.so"), meta(45, 0o100644, 1)),
            ],
        );
        assert!(run(&f).is_empty(), "{:?}", run(&f));
    }

    /// Lot 2.8e (A6): the benign writable shared mappings of a host —
    /// journald's journal, sssd's cache, a database's tdb, an SQLite
    /// `-shm`, a container's file through its overlay, a memfd, files on a
    /// device that holds no code — never refuse a grant.
    #[test]
    fn the_benign_writable_shared_mappings_never_refuse_a_grant() {
        let f = host(
            &[
                (300, line("08:03", 7, "/var/log/journal/abc/system.journal")),
                (301, line("08:03", 8, "/var/lib/sss/mc/passwd")),
                (302, line("08:03", 9, "/var/lib/samba/private/secrets.tdb")),
                (303, line("08:01", 10, "/root/app/db.sqlite-shm")),
                (304, line("00:01", 11, "/memfd:x (deleted)")),
                (305, line("00:1a", 12, "/dev/shm/x (deleted)")),
                // a temporary file unlinked once mapped, on the code's
                // device: its inode has no frozen name
                (307, line("08:01", 14, "/tmp/shm-x (deleted)")),
                (306, line("08:01", 13, "/usr/lib/r.so")), // read: not this line
            ],
            &[
                (
                    (1, "/var/log/journal/abc/system.journal"),
                    meta(7, 0o100640, 1),
                ),
                ((1, "/var/lib/sss/mc/passwd"), meta(8, 0o100644, 1)),
                (
                    (1, "/var/lib/samba/private/secrets.tdb"),
                    meta(9, 0o100600, 1),
                ),
                ((1, "/root/app/db.sqlite-shm"), meta(10, 0o100644, 1)),
            ],
        );
        f.maps.borrow_mut().insert(
            306,
            Some("7f0000000000-7f0000001000 r--s 00000000 08:01 13 /usr/lib/r.so\n".into()),
        );
        assert!(run(&f).is_empty(), "{:?}", run(&f));
        // a container's SQLite -shm through its overlay, placed by the
        // overlay's upper layer (the host's path)
        let mut f = host(
            &[(700, line("08:03", 20, "/data/db.sqlite-shm"))],
            &[(
                (1, "/var/lib/docker/overlay2/x/diff/data/db.sqlite-shm"),
                meta(20, 0o100644, 1),
            )],
        );
        f.own.insert(
            700,
            "90 80 0:99 / / rw - overlay overlay rw,lowerdir=l/A:l/B,upperdir=/var/lib/docker/overlay2/x/diff,workdir=/var/lib/docker/overlay2/x/work\n".into(),
        );
        assert!(run(&f).is_empty(), "{:?}", run(&f));
    }

    /// Lot 2.8e (A6): an overlay whose upper layer is a frozen directory is
    /// placed there; one whose upper layer cannot be read fails closed.
    #[test]
    fn an_overlay_over_the_frozen_code_is_placed_by_its_upper_layer() {
        let ovl = |upper: &str| {
            format!(
                "90 22 0:99 / /root/ovl rw - overlay overlay rw,lowerdir=/root/low,upperdir={upper},workdir=/root/w\n"
            )
        };
        let files = [(
            (1, "/usr/lib/nn-lab-d5/c121/up/c121a.so"),
            meta(30, 0o100644, 1),
        )];
        // its mapping placed through the upper layer, and the overlay itself
        // named (its holder's namespace)
        let mut f = host(&[(800, line("00:63", 30, "/root/ovl/c121a.so"))], &files);
        f.own
            .insert(800, format!("{PID1}{}", ovl("/usr/lib/nn-lab-d5/c121/up")));
        let got = run(&f);
        assert!(
            got.iter()
                .any(|g| g.contains("maps /root/ovl/c121a.so (the frozen")),
            "{got:?}"
        );
        assert!(
            got.iter()
                .any(|g| g.contains("namespace: the overlay at /root/ovl")),
            "{got:?}"
        );
        // a relative upper layer: neither can be placed
        f.own.insert(800, format!("{PID1}{}", ovl("up")));
        let got = run(&f);
        assert!(
            got.iter().any(|g| g.contains("not an absolute path")),
            "{got:?}"
        );
        assert!(got.iter().any(|g| g.contains("writes to up")), "{got:?}");
        // the upper path's inode number not the mapping's (xino, 6.9's
        // maps): the frozen file there is still judged
        let mut f = host(&[(800, line("00:63", 31, "/root/ovl/c121a.so"))], &files);
        f.own
            .insert(800, format!("{PID1}{}", ovl("/usr/lib/nn-lab-d5/c121/up")));
        assert!(
            run(&f)
                .iter()
                .any(|g| g.contains("maps /root/ovl/c121a.so (the frozen"))
        );
    }

    /// Lot 2.8e (the adversarial pass): an overlay whose upper layer or
    /// work directory is in the frozen code (or a checked directory) is
    /// named wherever it is mounted — PID 1's namespace (the caller) or
    /// any other the scan meets; a container's, a read-only one over the
    /// code (its lower layer), are not.
    #[test]
    fn an_overlay_writing_to_the_frozen_code_is_named_in_any_mount_namespace() {
        let held = held_paths(&canon);
        let at = |opts: &str| {
            parse_mountinfo(&format!(
                "90 22 0:99 / /root/ovl rw - overlay overlay {opts}\n"
            ))
        };
        for bad in [
            "rw,lowerdir=/root/low,upperdir=/usr/lib/x/up,workdir=/root/w",
            "rw,lowerdir=/root/low,upperdir=/root/up,workdir=/etc/apt/apt.conf.d/w",
            "rw,lowerdir=/root/low,upperdir=up,workdir=w",
            "rw,lowerdir=/root/low,upperdir=/etc/alternatives/u,workdir=/root/w",
        ] {
            assert_eq!(overlays_on_held(&at(bad), &held).len(), 1, "{bad}");
        }
        for good in [
            "rw,lowerdir=/var/lib/docker/overlay2/l/A,upperdir=/var/lib/docker/overlay2/x/diff,workdir=/var/lib/docker/overlay2/x/work",
            "ro,lowerdir=/usr/lib:/root/ext",
        ] {
            assert!(overlays_on_held(&at(good), &held).is_empty(), "{good}");
        }
        // in another namespace, met by the scan through a process of it
        let mut f = host(&[(900, String::new())], &[]);
        f.own.insert(
            900,
            format!("{PID1}91 22 0:98 / /mnt/o rw - overlay overlay rw,lowerdir=/root/l,upperdir=/usr/lib/u,workdir=/usr/lib/w\n"),
        );
        let got = run(&f);
        assert!(
            got.len() == 1
                && got[0].starts_with("pid 900's mount namespace: the overlay at /mnt/o"),
            "{got:?}"
        );
    }

    #[test]
    fn a_maps_line_is_read_with_its_path_and_its_deleted_mark() {
        let m = parse_map("7f1-7f2 rw-s 00000000 fd:01 1234    /a b\\012c (deleted)").unwrap();
        assert_eq!(m.dev, (0xfd, 1));
        assert_eq!((m.ino, m.path.as_str(), m.deleted), (1234, "/a b\nc", true));
        assert!(
            parse_map("7f1-7f2 rw-p 00000000 fd:01 1234 /a").is_none(),
            "private"
        );
        assert!(
            parse_map("7f1-7f2 r--s 00000000 fd:01 1234 /a").is_none(),
            "read-only"
        );
        assert!(parse_map("7f1-7f2 rw-s 00000000 00:00 0 [anon]").is_none());
    }

    #[test]
    fn a_path_is_placed_in_its_file_system_by_its_mount() {
        let pid1 = parse_mountinfo(&format!(
            "{PID1}41 22 0:40 /@/usr /usr rw - btrfs /dev/sdb rw\n42 22 8:1 /usr/lib /mnt/x rw - ext4 /dev/sda1 rw\n"
        ));
        let m = containing(&pid1, "/usr/lib/x.so").unwrap();
        assert_eq!(inside(m, "/usr/lib/x.so"), "/@/usr/lib/x.so");
        let m = containing(&pid1, "/mnt/x/a.so").unwrap();
        assert_eq!(inside(m, "/mnt/x/a.so"), "/usr/lib/a.so");
        let m = containing(&pid1, "/etc/x").unwrap();
        assert_eq!(inside(m, "/etc/x"), "/etc/x");
        assert!(glob_at_or_below("/etc/python3.12/x", "/etc/python3*"));
        assert!(!glob_at_or_below("/etc/python2/x", "/etc/python3*"));
    }
}
