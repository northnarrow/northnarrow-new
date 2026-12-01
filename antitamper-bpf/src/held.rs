//! The re-check 2 of #567, fix round 3 (the coordinator's decision): the
//! agent holds a descriptor of every link and program it pins.
//!
//! A link stays attached while one reference to it is left: its pin, or a
//! descriptor. The agent kept its deny links by their pins alone, so the
//! bpffs losing its last mount (an unmount of a subtree that takes
//! `/sys/fs/bpf` and every copy of it), or a pin removed or hidden,
//! detached the hook while the agent ran. Now every link and program the
//! agent pins goes through [`pin_link`], [`pin_fd`] or [`pin_prog`]
//! (`reattach_fresh*`, the start-in-cgroup tracker's, the liveness watch's,
//! the sysctl judge's, the module files' write history's), and a descriptor
//! of it is kept here for the process's life: attached while the agent
//! runs, whatever happens to its pin. The pin still carries it across the
//! agent's restart (the descriptors close with the process).
//!
//! The agent's own detach goes through [`crate::purge_stale_pin`], which
//! drops the descriptor held for that pin (or for the pins below that
//! directory) before the unlink: removing a pin still detaches what the
//! agent retires.
//!
//! [`vanished`] tells, for each object held, whether its pin still names
//! it (the inode it was pinned at, in the directory it was pinned in); the
//! integrity round signs a High for each one that does not, and [`repin`]
//! pins it again from the descriptor where its directory is still the one
//! it was pinned in — the next start finds it there.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow, bail};
use aya::programs::ProgramFd;
use aya::programs::links::{FdLink, PinnedLink};
use tracing::warn;

/// What a held descriptor is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Link,
    Prog,
}

impl Kind {
    /// Its name in a record.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Link => "link",
            Kind::Prog => "program",
        }
    }

    /// The `/proc/self/fdinfo` field of its id.
    fn field(self) -> &'static str {
        match self {
            Kind::Link => "link_id:",
            Kind::Prog => "prog_id:",
        }
    }
}

/// The most objects held. The agent pins about fifty links and as many
/// programs (its soft `RLIMIT_NOFILE` is raised to the hard limit, at most
/// 65 536, at the start); past this one an object is kept by its pin
/// alone, and that is said.
pub const MAX_HELD: usize = 1024;

/// A device and inode.
pub type Key = (u64, u64);

/// One object held: where it was pinned, what it is, and the descriptor.
struct Held {
    path: PathBuf,
    kind: Kind,
    id: u32,
    /// The pin's inode once pinned, and its directory's.
    pin: Key,
    dir: Key,
    fd: Holder,
}

/// The descriptor: ours (re-pinnable), or — when ours could not be opened
/// from the pin — aya's, which holds the link as well but cannot be pinned
/// again (aya keeps a `PinnedLink`'s descriptor private).
enum Holder {
    Own(OwnedFd),
    Aya(#[allow(dead_code)] PinnedLink),
}

/// The objects held, for the process's life: the one eBPF object's pins
/// (one boot per process).
static HELD: Mutex<Vec<Held>> = Mutex::new(Vec::new());

fn held() -> MutexGuard<'static, Vec<Held>> {
    HELD.lock().unwrap_or_else(|e| e.into_inner())
}

/// Pin `link` at `path` and hold a descriptor of it: ours, opened from the
/// pin and checked to be the same link — aya's `PinnedLink` handed back (a
/// caller may keep that descriptor too). When ours cannot be opened, aya's
/// is the one held (`None`): attached while the agent runs, not re-pinnable.
pub fn pin_link(link: FdLink, path: &Path) -> Result<Option<PinnedLink>> {
    // an id unread is 0: aya's descriptor is the one held then
    let info = link.info().ok();
    let id = info.as_ref().map(|i| i.id()).unwrap_or(0);
    let program = info.as_ref().map(|i| i.program_id()).unwrap_or(0);
    let pinned = pin_registered(
        &REGISTRAR,
        &[(Kind::Prog, program), (Kind::Link, id)],
        path,
        || {
            link.pin(path)
                .with_context(|| format!("pinning link {id} to {}", path.display()))
        },
    )?;
    match obj_get(path).and_then(|fd| {
        if id == 0 {
            bail!("the link's id unread");
        }
        same(fd, Kind::Link, id)
    }) {
        Ok(fd) => {
            keep(path, Kind::Link, id, Holder::Own(fd));
            Ok(Some(pinned))
        }
        Err(e) => {
            warn!(
                path = %path.display(),
                error = format!("{e:#}"),
                "anti-tamper: the link's descriptor held is aya's (ours not opened from its pin): \
                 attached while the agent runs, not re-pinnable"
            );
            keep(path, Kind::Link, id, Holder::Aya(pinned));
            Ok(None)
        }
    }
}

/// Pin the link or program behind `fd` at `path` (`BPF_OBJ_PIN`) and hold
/// a copy of the descriptor.
pub fn pin_fd(kind: Kind, fd: BorrowedFd<'_>, path: &Path) -> Result<()> {
    // its ids read before the pin: registered as the agent's before it
    // names them (an id unread is 0: said, not registered)
    let ids = ids_of(fd, kind);
    let (id, program) = match &ids {
        Ok((id, program)) => (*id, *program),
        Err(_) => (0, None),
    };
    let mut objects = vec![(kind, id)];
    if let Some(p) = program {
        objects.insert(0, (Kind::Prog, p));
    }
    pin_registered(&REGISTRAR, &objects, path, || {
        obj_pin(fd, path)
            .with_context(|| format!("pinning a {} to {}", kind.name(), path.display()))
    })?;
    // the pin made, holding is the second reference: a failure is said, the
    // object kept by its pin alone (as before)
    match fd
        .try_clone_to_owned()
        .map_err(anyhow::Error::from)
        .and_then(|own| Ok((ids.map(|(id, _)| id)?, own)))
    {
        Ok((id, own)) => keep(path, kind, id, Holder::Own(own)),
        Err(e) => warn!(
            path = %path.display(),
            error = format!("{e:#}"),
            "anti-tamper: a pinned {} not held: kept by its pin alone",
            kind.name()
        ),
    }
    Ok(())
}

/// Lot 2.4b: pin the map behind `fd` — a descriptor this process already
/// holds (the old agent's event rings at its stop, for the handover) — at
/// `path` (`BPF_OBJ_PIN`). No handle is taken by id: the descriptor is the
/// load's own. Not through [`pin_registered`]: the load's maps are in
/// `OWN_BPF_IDS` from the census on (their ids recorded at the load).
pub fn pin_map_fd(fd: BorrowedFd<'_>, path: &Path) -> Result<()> {
    obj_pin(fd, path).with_context(|| format!("pinning a map to {}", path.display()))
}

/// [`pin_fd`] for a program.
pub fn pin_prog(prog: &ProgramFd, path: &Path) -> Result<()> {
    pin_fd(Kind::Prog, prog.as_fd(), path)
}

/// Lot 2.4b (part 9): what registers an object as the agent's own — the
/// BPF guard's `OWN_BPF_IDS`, by kind and id — set by the guard's census
/// ([`register_own_with`]). From then on every pin made here registers its
/// objects (a link's program with it) BEFORE the pin names them: no pin of
/// the agent's names an object the guard does not know. The set pinned by
/// name (the exploit guard, the FIM observers, the connect deny …) is
/// pinned after the census, and its objects were registered only by the
/// late pass at the end of the start: until then a foreign root took a
/// handle on them by id, and the content judge (before 6.9) refused an
/// `OBJ_GET` of the exploit guard's program pins as a foreign program's.
/// Before the census none is set: the census registers what it finds
/// pinned and held.
pub type Registrar = Box<dyn Fn(Kind, u32) -> Result<()> + Send + Sync>;

/// The registrar in force (none before the census).
static REGISTRAR: Mutex<Option<Registrar>> = Mutex::new(None);

/// Set the registrar every later pin registers its objects with (the BPF
/// guard's census, once per start).
pub fn register_own_with(registrar: Registrar) {
    *REGISTRAR.lock().unwrap_or_else(|e| e.into_inner()) = Some(registrar);
}

/// Register `objects` with `registrar`'s registrar, then make the pin
/// (`pin`): the order is the point — a pin's objects are the agent's
/// before the pin names them. An id unread (0) or a registration that
/// fails is said (ERROR) and the pin made all the same: the object is the
/// agent's and the hook it carries keeps its persistence; the start's late
/// pass registers its objects again.
fn pin_registered<T>(
    registrar: &Mutex<Option<Registrar>>,
    objects: &[(Kind, u32)],
    path: &Path,
    pin: impl FnOnce() -> Result<T>,
) -> Result<T> {
    {
        let r = registrar.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(register) = r.as_ref() {
            for (kind, id) in objects {
                let outcome = if *id == 0 {
                    Err(anyhow!("its id unread"))
                } else {
                    register(*kind, *id)
                };
                if let Err(e) = outcome {
                    tracing::error!(
                        path = %path.display(),
                        kind = kind.name(),
                        id,
                        error = format!("{e:#}"),
                        "anti-tamper: an object about to be pinned NOT registered as the \
                         agent's own — the BPF guard does not refuse a foreign handle on it by \
                         id until the start's late pass registers it"
                    );
                }
            }
        }
    }
    pin()
}

/// The id of the `kind` object `fd` holds and, for a link, its program's —
/// one read of its fdinfo.
fn ids_of(fd: BorrowedFd<'_>, kind: Kind) -> Result<(u32, Option<u32>)> {
    let text = crate::kernel_roots::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
        .context("reading its fdinfo")?;
    let id =
        parse_id(&text, kind).ok_or_else(|| anyhow!("its fdinfo names no {}", kind.field()))?;
    let program = match kind {
        Kind::Link => link_program(&text),
        Kind::Prog => None,
    };
    Ok((id, program))
}

/// The program a link's fdinfo names (`prog_id:`).
fn link_program(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|l| l.strip_prefix("prog_id:"))
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|id| *id != 0)
}

/// Record a pinned object held: its pin's inode and its directory's.
fn keep(path: &Path, kind: Kind, id: u32, fd: Holder) {
    let (Ok(pin), Ok(dir)) = (
        key(path),
        key(path.parent().unwrap_or_else(|| Path::new("/"))),
    ) else {
        warn!(path = %path.display(), "anti-tamper: a pin unreadable just after pinning: not held");
        return;
    };
    let mut h = held();
    // the same path pinned again (an earlier object's pin was replaced
    // without the purge): the earlier one is no longer this pin's
    h.retain(|e| e.path != path);
    if h.len() >= MAX_HELD {
        warn!(
            path = %path.display(),
            max = MAX_HELD,
            "anti-tamper: too many objects held: this one is kept by its pin alone"
        );
        return;
    }
    h.push(Held {
        path: path.to_path_buf(),
        kind,
        id,
        pin,
        dir,
        fd,
    });
}

/// Drop the descriptors held for `path`, or for every pin below it when it
/// is a directory: the agent detaches them itself
/// ([`crate::purge_stale_pin`]). The number dropped.
pub fn release(path: &Path) -> usize {
    let mut h = held();
    let before = h.len();
    h.retain(|e| !e.path.starts_with(path));
    before - h.len()
}

/// The objects held now: their pin, kind and id.
pub fn held_now() -> Vec<(PathBuf, Kind, u32)> {
    held()
        .iter()
        .map(|e| (e.path.clone(), e.kind, e.id))
        .collect()
}

/// A test's object held at `path` (a descriptor of `/dev/null`): the
/// crate's tests of what the start does with the pins it holds.
#[cfg(test)]
pub(crate) fn keep_for_test(path: &Path, kind: Kind) {
    keep(
        path,
        kind,
        0,
        Holder::Own(std::fs::File::open("/dev/null").unwrap().into()),
    );
}

/// Why an object held no longer has its pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lost {
    /// Nothing at its path, its directory the one it was pinned in: a pin
    /// removed. It can be pinned again.
    Removed,
    /// Nothing at its path, and its directory gone or another one: the
    /// bpffs lost its mount, or one was laid over the directory.
    DirectoryGone,
    /// Another inode at its path (a pin replaced, or a mount over it).
    Replaced,
    /// Its path unreadable (the error).
    Unreadable(String),
}

impl Lost {
    /// Its words in a record.
    pub fn words(&self) -> String {
        match self {
            Lost::Removed => "its pin is gone".to_string(),
            Lost::DirectoryGone => {
                "its pin is gone with its directory (the bpffs unmounted, or a mount over it)"
                    .to_string()
            }
            Lost::Replaced => "its pin names another object".to_string(),
            Lost::Unreadable(e) => format!("its pin is unreadable ({e})"),
        }
    }
}

/// An object held whose pin no longer names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vanished {
    pub path: PathBuf,
    pub kind: Kind,
    pub id: u32,
    pub lost: Lost,
}

/// The objects held whose pin no longer names them.
pub fn vanished() -> Vec<Vanished> {
    let h = held();
    judge(
        h.iter()
            .map(|e| (e.path.as_path(), e.kind, e.id, e.pin, e.dir)),
        key,
    )
}

/// [`vanished`] over `entries` (`(path, kind, id, pin, dir)`), the inode of
/// a path read by `stat`.
pub fn judge<'a>(
    entries: impl Iterator<Item = (&'a Path, Kind, u32, Key, Key)>,
    stat: impl Fn(&Path) -> io::Result<Key>,
) -> Vec<Vanished> {
    let mut out = Vec::new();
    for (path, kind, id, pin, dir) in entries {
        let lost = match stat(path) {
            Ok(k) if k == pin => continue,
            Ok(_) => Lost::Replaced,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match stat(path.parent().unwrap_or_else(|| Path::new("/"))) {
                    Ok(d) if d == dir => Lost::Removed,
                    _ => Lost::DirectoryGone,
                }
            }
            Err(e) => Lost::Unreadable(e.kind().to_string()),
        };
        out.push(Vanished {
            path: path.to_path_buf(),
            kind,
            id,
            lost,
        });
    }
    out
}

/// Pin `v` again from its descriptor: only a [`Lost::Removed`] one, its
/// directory still the one it was pinned in (never into a directory laid
/// over it, nor a new bpffs). The pin's new inode is recorded.
pub fn repin(v: &Vanished) -> Result<()> {
    if v.lost != Lost::Removed {
        bail!("not pinned again: {}", v.lost.words());
    }
    let mut h = held();
    let Some(e) = h.iter_mut().find(|e| e.path == v.path && e.id == v.id) else {
        bail!("not pinned again: no longer held");
    };
    let Holder::Own(fd) = &e.fd else {
        bail!("not pinned again: its descriptor is aya's (not re-pinnable)");
    };
    let dir = key(e.path.parent().unwrap_or_else(|| Path::new("/")))
        .context("not pinned again: its directory unreadable")?;
    if dir != e.dir {
        bail!("not pinned again: its directory is another one now");
    }
    pin_registered(&REGISTRAR, &[(e.kind, e.id)], &e.path, || {
        obj_pin(fd.as_fd(), &e.path).context("not pinned again: BPF_OBJ_PIN")
    })?;
    e.pin = key(&e.path).context("pinned again, the new pin unreadable")?;
    Ok(())
}

/// The device and inode at `path`, a symbolic link not followed.
fn key(path: &Path) -> io::Result<Key> {
    crate::kernel_roots::symlink_metadata(path).map(|m| (m.dev(), m.ino()))
}

/// `fd` when it holds the `kind` object `id`.
fn same(fd: OwnedFd, kind: Kind, id: u32) -> Result<OwnedFd> {
    let got = id_of(fd.as_fd(), kind)?;
    if got != id {
        bail!("the pin names {} {got}, not {id}", kind.name());
    }
    Ok(fd)
}

/// The id of the `kind` object `fd` holds, from `/proc/self/fdinfo`.
fn id_of(fd: BorrowedFd<'_>, kind: Kind) -> Result<u32> {
    let text = crate::kernel_roots::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
        .context("reading its fdinfo")?;
    parse_id(&text, kind).ok_or_else(|| anyhow!("its fdinfo names no {}", kind.field()))
}

/// The `kind` id in an fdinfo text: `link_id` for a link, `prog_id` for a
/// program (a link prints its program's id too: a program's id is read only
/// from a text that names no link).
pub fn parse_id(text: &str, kind: Kind) -> Option<u32> {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.trim().parse::<u32>().ok())
    };
    match kind {
        Kind::Link => field("link_id:"),
        Kind::Prog if field("link_id:").is_some() => None,
        Kind::Prog => field("prog_id:"),
    }
}

/// `union bpf_attr` for `BPF_OBJ_PIN` and `BPF_OBJ_GET` (a shorter size
/// than the union is accepted: the rest is zero).
#[repr(C)]
struct ObjAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

fn sys_obj(cmd: u32, path: &Path, fd: u32) -> io::Result<i64> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let attr = ObjAttr {
        pathname: c.as_ptr() as u64,
        bpf_fd: fd,
        file_flags: 0,
    };
    // SAFETY: a plain syscall with a valid, fully initialised attr of its
    // exact size; `c` outlives the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd as libc::c_long,
            &attr as *const ObjAttr as *const libc::c_void,
            std::mem::size_of::<ObjAttr>() as u32,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(r)
}

/// `BPF_OBJ_PIN` of `fd` at `path`.
fn obj_pin(fd: BorrowedFd<'_>, path: &Path) -> io::Result<()> {
    sys_obj(common::bpf_cmd::BPF_OBJ_PIN, path, fd.as_raw_fd() as u32).map(drop)
}

/// `BPF_OBJ_GET` of the pin at `path`, the descriptor owned.
fn obj_get(path: &Path) -> Result<OwnedFd> {
    let fd = sys_obj(common::bpf_cmd::BPF_OBJ_GET, path, 0)
        .with_context(|| format!("BPF_OBJ_GET of {}", path.display()))?;
    // SAFETY: a fresh descriptor the kernel returned, owned here only.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

// ── Lot 2.4b: an upgrade with no protection gap ─────────────────────────
//
// An upgrade moves the predecessor's pin root aside ([`crate::handover_dir`],
// `<root>-handover`) instead of removing it: its links stay pinned and its
// deny hooks enforcing while the new agent loads into a fresh pin root
// (fresh maps: an upgrade's maps may not be the predecessor's layout). The
// new agent holds a descriptor of each of the predecessor's links
// ([`adopt_predecessor`]: they stay attached if a pin is removed or hidden
// meanwhile) and releases them ([`release_predecessor`]) only with a
// [`Verified`]: every one of its own programs attached and its deny
// self-test passed. There is no instant with neither set attached.

/// Lot 2.4b: what a pin holds, as the signed handover manifest names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjKind {
    Link,
    Prog,
    Map,
}

impl ObjKind {
    /// Its word in the manifest.
    pub fn word(self) -> &'static str {
        match self {
            ObjKind::Link => "link",
            ObjKind::Prog => "prog",
            ObjKind::Map => "map",
        }
    }
    /// The kind a manifest's word names.
    pub fn from_word(w: &str) -> Option<ObjKind> {
        match w {
            "link" => Some(ObjKind::Link),
            "prog" => Some(ObjKind::Prog),
            "map" => Some(ObjKind::Map),
            _ => None,
        }
    }
}

/// Lot 2.4b: the kind and id of the object an fdinfo text describes — a
/// link's names its link id (and its program's), a map's its map id, a
/// program's its program id.
pub fn parse_object(text: &str) -> Option<(ObjKind, u32)> {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.trim().parse::<u32>().ok())
    };
    if let Some(id) = field("link_id:") {
        return Some((ObjKind::Link, id));
    }
    if let Some(id) = field("map_id:") {
        return Some((ObjKind::Map, id));
    }
    field("prog_id:").map(|id| (ObjKind::Prog, id))
}

/// Lot 2.4b: one pin of a set — its path below the pin root, what it holds
/// and that object's id (the signed handover manifest's line).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PinEntry {
    pub rel: PathBuf,
    pub kind: ObjKind,
    pub id: u32,
}

/// Every pin file below `root` (sub-directories walked), by its path below
/// `root`.
fn pin_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut dirs = vec![PathBuf::new()];
    while let Some(rel) = dirs.pop() {
        let here = root.join(&rel);
        for e in std::fs::read_dir(&here).with_context(|| format!("reading {}", here.display()))? {
            let e = e.with_context(|| format!("reading {}", here.display()))?;
            let r = rel.join(e.file_name());
            if crate::kernel_roots::symlink_metadata(e.path()).is_ok_and(|m| m.is_dir()) {
                dirs.push(r);
            } else {
                out.push(r);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// What the pin at `path` holds, opened with `BPF_OBJ_GET` (the descriptor
/// kept).
fn object_at(path: &Path) -> Result<(ObjKind, u32, OwnedFd)> {
    let fd = obj_get(path)?;
    let text = crate::kernel_roots::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
        .context("reading its fdinfo")?;
    let (kind, id) =
        parse_object(&text).ok_or_else(|| anyhow!("its fdinfo names no BPF object"))?;
    Ok((kind, id, fd))
}

/// Lot 2.4b: the set pinned below `root` — every pin, what it holds and
/// its id: what the old agent signs in the handover manifest before it
/// stops. `Err` naming the first pin that cannot be told (a manifest that
/// left one out would make it a stranger to the successor).
pub fn inventory(root: &Path) -> Result<Vec<PinEntry>> {
    let mut out = Vec::new();
    for rel in pin_files(root)? {
        let (kind, id, _) =
            object_at(&root.join(&rel)).with_context(|| format!("{}", rel.display()))?;
        out.push(PinEntry { rel, kind, id });
    }
    Ok(out)
}

/// Lot 2.4b: the predecessor's pins found in the handover directory that
/// its signed manifest names (each link held), and what it does not.
pub struct Predecessor {
    dir: PathBuf,
    /// The adopted entries, in the order they are released ([`release_order`]).
    entries: Vec<PathBuf>,
    /// A descriptor of each adopted link.
    links: Vec<OwnedFd>,
    /// Pins of the directory the manifest does not name, or that hold
    /// another object than it says (`<path>: <why>`): foreign, never
    /// released here, censused and signed as such.
    foreign: Vec<String>,
    /// The manifest's pins not found (`<path>`).
    missing: Vec<String>,
}

impl Predecessor {
    /// The handover directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    /// How many pins were adopted, and how many of its links are held.
    pub fn counts(&self) -> (usize, usize) {
        (self.entries.len(), self.links.len())
    }
    /// The directory's pins that are not the manifest's.
    pub fn foreign(&self) -> &[String] {
        &self.foreign
    }
    /// The manifest's pins the directory lacks.
    pub fn missing(&self) -> &[String] {
        &self.missing
    }
    /// The adopted pins (absolute paths), in their release order: the
    /// census counts them as the predecessor's, not as foreign.
    pub fn adopted(&self) -> &[PathBuf] {
        &self.entries
    }
}

/// Lot 2.4b: the proof that this start attached every one of its programs
/// and that ITS OWN deny hooks refused the deny self-test — the only way to
/// [`release_predecessor`]. Made only by the self-test
/// (`agent/src/boot/deny_selftest.rs`: the ratchet `xtask/tests/held_pins.rs`
/// names its only caller); no other constructor, no `Default`, no `Clone`.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    programs: usize,
}

impl Verified {
    /// `attached` programs attached, `missing` the ones that are not;
    /// `denied` the self-test's attempt refused, `denied_by_own_set` its
    /// refusal record read from this start's own ring — with both sets
    /// attached, a refusal by the predecessor's hooks alone proves nothing
    /// of this start's. A proof only with nothing missing, at least one
    /// program attached and the attempt refused by this set — else why not
    /// (a timeout or an inconclusive self-test is no proof: fail-closed).
    pub fn from_selftest(
        attached: usize,
        missing: &[String],
        denied: bool,
        denied_by_own_set: bool,
    ) -> std::result::Result<Verified, String> {
        if !missing.is_empty() {
            return Err(format!(
                "{} of this start's programs not attached ({})",
                missing.len(),
                missing.join("; ")
            ));
        }
        if attached == 0 {
            return Err("no program of this start attached".to_string());
        }
        if !denied {
            return Err("the deny self-test's attempt was not refused".to_string());
        }
        if !denied_by_own_set {
            return Err(
                "the deny self-test's refusal was not read from this start's own ring \
                 (the predecessor's hooks may have refused it alone)"
                    .to_string(),
            );
        }
        Ok(Verified { programs: attached })
    }
    /// The programs attached.
    pub fn programs(&self) -> usize {
        self.programs
    }
}

/// Lot 2.4b: what [`release_predecessor`] removed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Released {
    /// The programs of this start the proof counted.
    pub verified_programs: usize,
    pub links: usize,
    pub programs: usize,
    pub others: usize,
    /// The entries that could not be removed (path: error), and the
    /// foreign pins left in the directory.
    pub left: Vec<String>,
}

/// Lot 2.4b: the order the predecessor's pins are released in — its links
/// first (each one detaches a hook of the old set: the new set is attached),
/// then its programs, then the rest (maps), by name within each.
pub fn release_order(mut names: Vec<PathBuf>) -> Vec<PathBuf> {
    let rank = |p: &PathBuf| {
        let n = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if n.starts_with("link_") {
            0
        } else if n.starts_with("prog_") {
            1
        } else {
            2
        }
    };
    names.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.cmp(b)));
    names
}

/// One pin of a directory: its path below it, what it holds or why that
/// is unknown.
pub type FoundPin = (PathBuf, std::result::Result<(ObjKind, u32), String>);

/// Lot 2.4b: the directory's pins (`found`: path below it, what it holds
/// or why that is unknown) against the signed manifest's (`listed`): the
/// adopted ones (named with the same object), the foreign ones (not named,
/// another object, or unknown), the manifest's ones not found.
pub fn match_manifest(
    found: Vec<FoundPin>,
    listed: &[PinEntry],
) -> (Vec<PathBuf>, Vec<String>, Vec<String>) {
    let mut adopted = Vec::new();
    let mut foreign = Vec::new();
    for (rel, what) in found {
        let named = listed.iter().find(|e| e.rel == rel);
        match (what, named) {
            (Ok((kind, id)), Some(e)) if e.kind == kind && e.id == id => adopted.push(rel),
            (Ok((kind, id)), Some(e)) => foreign.push(format!(
                "{}: holds {} {id}, the manifest names {} {}",
                rel.display(),
                kind.word(),
                e.kind.word(),
                e.id
            )),
            (Ok((kind, id)), None) => foreign.push(format!(
                "{}: {} {id}, not in the signed manifest",
                rel.display(),
                kind.word()
            )),
            (Err(why), _) => foreign.push(format!("{}: {why}", rel.display())),
        }
    }
    let missing = listed
        .iter()
        .filter(|e| !adopted.contains(&e.rel))
        .filter(|e| {
            !foreign
                .iter()
                .any(|f| f.starts_with(&format!("{}:", e.rel.display())))
        })
        .map(|e| e.rel.display().to_string())
        .collect();
    (adopted, foreign, missing)
}

/// Lot 2.4b: of the descriptors opened in the handover directory, the
/// adopted links' only — a foreign link pin's object is never held by this
/// process (it stays the planter's: named in `foreign`, left alone).
pub fn adopted_links<F>(fds: Vec<(PathBuf, ObjKind, F)>, adopted: &[PathBuf]) -> Vec<F> {
    fds.into_iter()
        .filter(|(rel, kind, _)| *kind == ObjKind::Link && adopted.contains(rel))
        .map(|(_, _, fd)| fd)
        .collect()
}

/// Lot 2.4b: adopt the predecessor's pins in `dir` (the handover
/// directory) that its signed manifest names (`listed`, verified by the
/// caller), each of its links held by a descriptor of this process. Every
/// other pin there is foreign: left alone, and named. `Err` when `dir`
/// cannot be read.
pub fn adopt_predecessor(dir: &Path, listed: &[PinEntry]) -> Result<Predecessor> {
    let mut found = Vec::new();
    let mut fds = Vec::new();
    for rel in pin_files(dir)? {
        match object_at(&dir.join(&rel)) {
            Ok((kind, id, fd)) => {
                found.push((rel.clone(), Ok((kind, id))));
                fds.push((rel, kind, fd));
            }
            Err(e) => found.push((rel, Err(format!("{e:#}")))),
        }
    }
    let (adopted, foreign, missing) = match_manifest(found, listed);
    let links = adopted_links(fds, &adopted);
    Ok(Predecessor {
        dir: dir.to_path_buf(),
        entries: release_order(adopted.iter().map(|r| dir.join(r)).collect()),
        links,
        foreign,
        missing,
    })
}

/// Lot 2.4b: release the predecessor — only with `verified` (every one of
/// this start's programs attached, its own deny hooks refused the
/// self-test). Each adopted pin is unlinked in [`release_order`], then the
/// descriptors held are dropped and the emptied directories removed; the
/// foreign pins stay (named in `left`). What was removed, and what was
/// left.
pub fn release_predecessor(p: Predecessor, verified: Verified) -> Released {
    let mut out = Released {
        verified_programs: verified.programs(),
        ..Released::default()
    };
    for e in &p.entries {
        let n = e
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match std::fs::remove_file(e) {
            Ok(()) if n.starts_with("link_") => out.links += 1,
            Ok(()) if n.starts_with("prog_") => out.programs += 1,
            Ok(()) => out.others += 1,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => out.left.push(format!("{}: {err}", e.display())),
        }
    }
    drop(p.links);
    // the emptied sub-directories, deepest first, then the directory
    let mut dirs: Vec<PathBuf> = p
        .entries
        .iter()
        .filter_map(|e| e.parent().map(Path::to_path_buf))
        .filter(|d| d != &p.dir && d.starts_with(&p.dir))
        .collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    dirs.dedup();
    for d in dirs.iter().chain(std::iter::once(&p.dir)) {
        if let Err(err) = std::fs::remove_dir(d) {
            if err.kind() != io::ErrorKind::NotFound && p.foreign.is_empty() {
                out.left.push(format!("{}: {err}", d.display()));
            }
        }
    }
    out.left
        .extend(p.foreign.iter().map(|f| format!("foreign, left: {f}")));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn stat_of(m: HashMap<&'static str, Key>) -> impl Fn(&Path) -> io::Result<Key> {
        move |p: &Path| {
            m.get(p.to_str().unwrap())
                .copied()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }

    const D: &str = "/sys/fs/bpf/northnarrow";
    const L: &str = "/sys/fs/bpf/northnarrow/link_task_kill";
    const P: &str = "/sys/fs/bpf/northnarrow/prog_task_kill";

    fn entries() -> Vec<(&'static Path, Kind, u32, Key, Key)> {
        vec![
            (Path::new(L), Kind::Link, 7, (40, 11), (40, 2)),
            (Path::new(P), Kind::Prog, 31, (40, 12), (40, 2)),
        ]
    }

    /// Named test (lot 2.4b, part 9 — lab-vm's privileged
    /// `every_object_pinned_under_the_pin_directories_is_registered_as_the_agent_s`):
    /// once the census set a registrar, a pin's objects (a link's program
    /// with it) are registered as the agent's own BEFORE the pin names
    /// them; an id unread or a refused registration is no reason to leave
    /// the hook unpinned; before the census nothing is registered (the
    /// census reads what is pinned).
    #[test]
    fn a_pin_s_objects_are_the_agent_s_before_the_pin_names_them() {
        let dir = tempfile::tempdir().unwrap();
        let pin = dir.path().join("link_epg_lite_exec");
        let seen: std::sync::Arc<Mutex<Vec<(Kind, u32, bool)>>> = Default::default();
        let slot: Mutex<Option<Registrar>> = Mutex::new(None);
        let make = |p: &Path| {
            let p = p.to_path_buf();
            move || std::fs::write(&p, "").map_err(anyhow::Error::from)
        };
        // before the census: pinned, nothing registered
        pin_registered(&slot, &[(Kind::Link, 7)], &pin, make(&pin)).unwrap();
        assert!(pin.exists());
        std::fs::remove_file(&pin).unwrap();
        let (s, p) = (seen.clone(), pin.clone());
        *slot.lock().unwrap() = Some(Box::new(move |kind, id| {
            s.lock().unwrap().push((kind, id, p.exists()));
            if id == 99 {
                bail!("the map is full")
            } else {
                Ok(())
            }
        }));
        pin_registered(
            &slot,
            &[(Kind::Prog, 31), (Kind::Link, 7)],
            &pin,
            make(&pin),
        )
        .unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(Kind::Prog, 31, false), (Kind::Link, 7, false)],
            "registered after the pin was made"
        );
        assert!(pin.exists());
        // an id unread is not registered (0 is no object); a refused
        // registration: pinned all the same
        std::fs::remove_file(&pin).unwrap();
        seen.lock().unwrap().clear();
        pin_registered(
            &slot,
            &[(Kind::Prog, 0), (Kind::Link, 99)],
            &pin,
            make(&pin),
        )
        .unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![(Kind::Link, 99, false)]);
        assert!(pin.exists());
        // a link's fdinfo names its program
        let text = "pos:\t0\nlink_type:\ttracing\nlink_id:\t7\nprog_tag:\tab\nprog_id:\t31\n";
        assert_eq!(parse_id(text, Kind::Link), Some(7));
        assert_eq!(link_program(text), Some(31));
        assert_eq!(link_program("link_id:\t7\nprog_id:\t0\n"), None);
    }

    /// Named test (fix round 3 of #567): a pin as pinned is no finding.
    #[test]
    fn pins_as_pinned_are_not_vanished() {
        let s = stat_of(HashMap::from([(D, (40, 2)), (L, (40, 11)), (P, (40, 12))]));
        assert!(judge(entries().into_iter(), s).is_empty());
    }

    /// Named test: a pin removed (`rm` of `link_task_kill`) while the agent
    /// holds the link is told, re-pinnable; the other untouched.
    #[test]
    fn a_removed_pin_is_vanished_and_repinnable() {
        let s = stat_of(HashMap::from([(D, (40, 2)), (P, (40, 12))]));
        let v = judge(entries().into_iter(), s);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].path, Path::new(L));
        assert_eq!((v[0].kind, v[0].id), (Kind::Link, 7));
        assert_eq!(v[0].lost, Lost::Removed);
    }

    /// Named test: the bpffs unmounted (nothing at the directory), or a new
    /// bpffs or a tmpfs over it (another inode at the directory): every pin
    /// gone with its directory — never re-pinned there.
    #[test]
    fn a_lost_directory_is_never_repinned_into() {
        for s in [
            stat_of(HashMap::new()),
            stat_of(HashMap::from([(D, (41, 2))])),
        ] {
            let v = judge(entries().into_iter(), s);
            assert_eq!(v.len(), 2);
            assert!(v.iter().all(|x| x.lost == Lost::DirectoryGone));
            for x in &v {
                let e = repin(x).unwrap_err().to_string();
                assert!(e.contains("not pinned again"), "{e}");
            }
        }
    }

    /// Named test: another inode at the pin's path (a pin replaced, or a
    /// file bound over it) is told as such.
    #[test]
    fn a_replaced_pin_is_vanished() {
        let s = stat_of(HashMap::from([(D, (40, 2)), (L, (40, 99)), (P, (40, 12))]));
        let v = judge(entries().into_iter(), s);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].lost, Lost::Replaced);
        let e = repin(&v[0]).unwrap_err().to_string();
        assert!(e.contains("its pin names another object"), "{e}");
    }

    /// Named test: an unreadable pin is told with its error, not taken for
    /// one in place.
    #[test]
    fn an_unreadable_pin_is_vanished() {
        let s = |p: &Path| {
            if p == Path::new(L) {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else if p == Path::new(P) {
                Ok((40, 12))
            } else {
                Ok((40, 2))
            }
        };
        let v = judge(entries().into_iter(), s);
        assert_eq!(v.len(), 1);
        assert!(matches!(&v[0].lost, Lost::Unreadable(e) if e.contains("permission")));
    }

    /// Named test: the ids read from fdinfo — a link's own id (never its
    /// program's), a program's only from a text that names no link.
    #[test]
    fn fdinfo_ids_by_kind() {
        let link = "pos:\t0\nflags:\t02000000\nmnt_id:\t15\nino:\t1057\nlink_type:\ttracing\n\
                    link_id:\t7\nprog_tag:\tabc\nprog_id:\t31\nattach_type:\t27\n";
        let prog = "pos:\t0\nflags:\t02000002\nprog_type:\t29\nprog_jited:\t1\n\
                    prog_tag:\tabc\nmemlock:\t4096\nprog_id:\t31\n";
        assert_eq!(parse_id(link, Kind::Link), Some(7));
        assert_eq!(parse_id(link, Kind::Prog), None);
        assert_eq!(parse_id(prog, Kind::Prog), Some(31));
        assert_eq!(parse_id(prog, Kind::Link), None);
        assert_eq!(parse_id("pos:\t0\n", Kind::Prog), None);
    }

    /// The attr is the kernel's head of `union bpf_attr` for `BPF_OBJ_*`.
    #[test]
    fn obj_attr_is_the_kernels_head() {
        assert_eq!(std::mem::size_of::<ObjAttr>(), 16);
        assert_eq!(common::bpf_cmd::BPF_OBJ_PIN, 6);
        assert_eq!(common::bpf_cmd::BPF_OBJ_GET, 7);
    }

    /// Named test: a pin held again at the same path replaces the earlier
    /// entry (the earlier object is no longer that pin's); a removed pin is
    /// never pinned into a directory that is another one now.
    #[test]
    fn keep_replaces_the_same_path_and_repin_checks_the_directory() {
        let d = std::env::temp_dir().join(format!("nn-held-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let pin = d.join("link_x");
        std::fs::write(&pin, b"").unwrap();
        let null = || Holder::Own(std::fs::File::open("/dev/null").unwrap().into());
        keep(&pin, Kind::Link, 5, null());
        keep(&pin, Kind::Link, 6, null());
        let mine: Vec<u32> = held_now()
            .into_iter()
            .filter(|(p, ..)| *p == pin)
            .map(|(_, _, id)| id)
            .collect();
        assert_eq!(mine, vec![6]);
        {
            let mut h = held();
            let e = h.iter_mut().find(|e| e.path == pin).unwrap();
            e.dir = (0, 0);
        }
        std::fs::remove_file(&pin).unwrap();
        let v = Vanished {
            path: pin.clone(),
            kind: Kind::Link,
            id: 6,
            lost: Lost::Removed,
        };
        let e = repin(&v).unwrap_err().to_string();
        assert!(e.contains("its directory is another one now"), "{e}");
        assert!(!pin.exists());
        assert_eq!(release(&d), 1);
        let _ = std::fs::remove_dir(&d);
    }

    /// Named test: the agent's own purge drops the descriptors it holds for
    /// that pin, or below that directory — never a neighbour's (a held
    /// descriptor would keep a link the agent retires attached).
    #[test]
    fn release_drops_the_pin_and_those_below_only() {
        let fd = || Holder::Own(std::fs::File::open("/dev/null").unwrap().into());
        let base = Path::new("/nn-test-held");
        {
            let mut h = held();
            for (p, id) in [
                ("link_a", 1u32),
                ("prog_a", 2),
                ("sub/link_b", 3),
                ("link_ab", 4),
            ] {
                h.push(Held {
                    path: base.join(p),
                    kind: Kind::Link,
                    id,
                    pin: (0, id as u64),
                    dir: (0, 0),
                    fd: fd(),
                });
            }
        }
        let ours = |h: &[Held]| -> Vec<u32> {
            h.iter()
                .filter(|e| e.path.starts_with(base))
                .map(|e| e.id)
                .collect()
        };
        assert_eq!(release(&base.join("link_a")), 1);
        assert_eq!(ours(&held()), vec![2, 3, 4]);
        assert_eq!(release(&base.join("sub")), 1);
        assert_eq!(ours(&held()), vec![2, 4]);
        assert_eq!(release(&base.join("missing")), 0);
        assert_eq!(release(base), 2);
        assert!(ours(&held()).is_empty());
    }

    /// Named test (lot 2.4b): the predecessor's links are released first
    /// (each detaches a hook of the old set), then its programs, then its
    /// maps — by name within each kind.
    #[test]
    fn the_predecessor_is_released_links_first() {
        let got = release_order(
            [
                "PROTECTED_PIDS",
                "prog_task_kill",
                "link_task_kill",
                "link_bpf",
                "prog_bpf",
                "EXEC_MARKS",
            ]
            .iter()
            .map(|n| PathBuf::from(format!("/h/{n}")))
            .collect(),
        );
        let names: Vec<_> = got
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "link_bpf",
                "link_task_kill",
                "prog_bpf",
                "prog_task_kill",
                "EXEC_MARKS",
                "PROTECTED_PIDS"
            ]
        );
    }

    /// Named test (lot 2.4b): the proof of a verified start — nothing
    /// missing, at least one program attached, the self-test's attempt
    /// refused AND its refusal read from this start's own ring (with both
    /// sets attached the predecessor's hooks may refuse it alone); each
    /// lack refuses it with its reason.
    #[test]
    fn only_a_whole_verified_start_may_release_the_predecessor() {
        assert_eq!(
            Verified::from_selftest(30, &[], true, true)
                .unwrap()
                .programs(),
            30
        );
        let e = Verified::from_selftest(30, &["task_kill not attached".to_string()], true, true)
            .unwrap_err();
        assert!(e.contains("1 of this start's programs not attached"), "{e}");
        assert!(
            Verified::from_selftest(0, &[], true, true)
                .unwrap_err()
                .contains("no program")
        );
        assert!(
            Verified::from_selftest(30, &[], false, true)
                .unwrap_err()
                .contains("not refused")
        );
        assert!(
            Verified::from_selftest(30, &[], true, false)
                .unwrap_err()
                .contains("own ring")
        );
    }

    /// Named test (lot 2.4b, the hardened handover's requirement 4): only
    /// the pins the signed manifest names, holding the object it names,
    /// are adopted; a pin it does not name, or one holding another object
    /// (a pin replaced), or one that cannot be told, is foreign; the
    /// manifest's pins not found are named.
    #[test]
    fn only_the_adopted_links_are_held() {
        let p = PathBuf::from;
        let fds = vec![
            (p("link_task_kill"), ObjKind::Link, "own link"),
            (p("prog_task_kill"), ObjKind::Prog, "own prog"),
            (p("link_planted"), ObjKind::Link, "planted link"),
            (p("sub/link_x"), ObjKind::Link, "own link below"),
        ];
        let adopted = [p("link_task_kill"), p("prog_task_kill"), p("sub/link_x")];
        assert_eq!(
            adopted_links(fds, &adopted),
            ["own link", "own link below"],
            "a planted link is never held, a program is no link"
        );
    }

    #[test]
    fn only_the_signed_manifest_s_pins_are_adopted() {
        let e = |rel: &str, kind, id| PinEntry {
            rel: PathBuf::from(rel),
            kind,
            id,
        };
        let listed = [
            e("link_task_kill", ObjKind::Link, 7),
            e("prog_task_kill", ObjKind::Prog, 41),
            e("PROTECTED_PIDS", ObjKind::Map, 12),
            e("sub/link_x", ObjKind::Link, 9),
            e("ring_FS_PROTECT_EVENTS", ObjKind::Map, 13),
        ];
        let found = vec![
            (PathBuf::from("link_task_kill"), Ok((ObjKind::Link, 7))),
            (PathBuf::from("prog_task_kill"), Ok((ObjKind::Prog, 41))),
            // replaced: the name kept, another map behind it
            (PathBuf::from("PROTECTED_PIDS"), Ok((ObjKind::Map, 99))),
            // planted
            (PathBuf::from("link_planted"), Ok((ObjKind::Link, 77))),
            (
                PathBuf::from("sub/link_x"),
                Err("BPF_OBJ_GET: EPERM".to_string()),
            ),
        ];
        let (adopted, foreign, missing) = match_manifest(found, &listed);
        assert_eq!(
            adopted,
            [
                PathBuf::from("link_task_kill"),
                PathBuf::from("prog_task_kill")
            ]
        );
        assert_eq!(foreign.len(), 3, "{foreign:?}");
        assert!(
            foreign[0].contains("holds map 99, the manifest names map 12"),
            "{foreign:?}"
        );
        assert!(foreign[1].contains("link_planted: link 77, not in the signed manifest"));
        assert!(foreign[2].contains("sub/link_x: BPF_OBJ_GET"));
        assert_eq!(missing, ["ring_FS_PROTECT_EVENTS"]);
        // every word round-trips, an unknown one is none
        for k in [ObjKind::Link, ObjKind::Prog, ObjKind::Map] {
            assert_eq!(ObjKind::from_word(k.word()), Some(k));
        }
        assert_eq!(ObjKind::from_word("file"), None);
    }

    /// Named test (lot 2.4b): the object an fdinfo names — a link (which
    /// names its program too), a map, a program.
    #[test]
    fn the_pins_object_is_told_by_its_fdinfo() {
        assert_eq!(
            parse_object("link_type:\ttracing\nlink_id:\t5\nprog_tag:\tab\nprog_id:\t40\n"),
            Some((ObjKind::Link, 5))
        );
        assert_eq!(
            parse_object("map_type:\t27\nkey_size:\t0\nmap_id:\t13\nfrozen:\t0\n"),
            Some((ObjKind::Map, 13))
        );
        assert_eq!(
            parse_object("prog_type:\t29\nprog_tag:\tab\nprog_id:\t40\n"),
            Some((ObjKind::Prog, 40))
        );
        assert_eq!(parse_object("pos:\t0\nflags:\t02\n"), None);
    }

    /// Named test (lot 2.4b): the release removes the adopted pins (links,
    /// programs, the rest, counted by kind) and the emptied directories;
    /// a foreign pin stays, and so does its directory, both named. The
    /// handover directory is the pin root's sibling.
    #[test]
    fn the_release_removes_the_handover_directory() {
        let base = std::env::temp_dir().join(format!("nn-handover-{}", std::process::id()));
        let root = base.join("northnarrow");
        let dir = crate::handover_dir(&root).unwrap();
        assert_eq!(dir, base.join("northnarrow-handover"));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for n in ["link_a", "link_b", "prog_a", "MAP", "sub/link_c"] {
            std::fs::write(dir.join(n), b"").unwrap();
        }
        let adopted = ["link_a", "link_b", "prog_a", "MAP", "sub/link_c"];
        let mk = |foreign: Vec<String>| Predecessor {
            dir: dir.clone(),
            entries: release_order(adopted.iter().map(|r| dir.join(r)).collect()),
            links: Vec::new(),
            foreign,
            missing: Vec::new(),
        };
        // plain files on no bpffs: none is told, all foreign
        let p = adopt_predecessor(&dir, &[]).unwrap();
        assert_eq!(p.counts(), (0, 0));
        assert_eq!(p.foreign().len(), 5, "{:?}", p.foreign());
        let proof = || Verified::from_selftest(1, &[], true, true).unwrap();
        let r = release_predecessor(mk(Vec::new()), proof());
        assert_eq!(
            (r.verified_programs, r.links, r.programs, r.others),
            (1, 3, 1, 1)
        );
        assert!(r.left.is_empty(), "{:?}", r.left);
        assert!(!dir.exists());
        // a foreign pin stays, named
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for n in [
            "link_a",
            "link_b",
            "prog_a",
            "MAP",
            "sub/link_c",
            "link_planted",
        ] {
            std::fs::write(dir.join(n), b"").unwrap();
        }
        let r = release_predecessor(mk(vec!["link_planted: link 77".to_string()]), proof());
        assert_eq!(r.links, 3);
        assert_eq!(r.left, ["foreign, left: link_planted: link 77"]);
        assert!(dir.join("link_planted").exists() && !dir.join("sub").exists());
        assert!(crate::handover_dir(Path::new("/")).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }
}
