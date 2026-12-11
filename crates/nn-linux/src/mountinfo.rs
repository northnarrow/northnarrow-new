//! The one reader of a `mountinfo` table (`proc(5)`): the start's mount
//! check (`boot::continuity`) and the self-integrity watcher read the same
//! parse (lab PR 265, the independent review of #468: R1, R3).
//!
//! The kernel writes each line as fields separated by one ASCII space, and
//! escapes only four bytes in a path — space `\040`, tab `\011`, newline
//! `\012`, backslash `\134` (`mangle()`, fs/proc_namespace.c); every other
//! byte of a path comes out as it is, valid UTF-8 or not. So the table is
//! read as bytes, split on `b'\n'` and `b' '` only (never on the other
//! Unicode spaces — a U+00A0 in a directory's name shifted every field
//! after it when `str::split_whitespace` did the split, and a bind over the
//! agent's directory went unseen), each `\ooo` turned back into its byte,
//! and the paths kept as `OsString`s: no byte is lost, and no byte that is
//! not UTF-8 makes the table unreadable (it did with `read_to_string`, and
//! an unprivileged FUSE mount on such a name could keep the agent from
//! starting).
//!
//! A line whose shape is not the kernel's (an id that is not a number, a
//! device that is not `major:minor`, a path that is not absolute, no single
//! `-` separator followed by the filesystem type, the source and the super
//! options) is kept apart ([`Malformed`]), with its mount point when that
//! field can still be read: the caller decides whether it concerns what it
//! checks.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// One mount of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub id: u64,
    pub parent: u64,
    /// The filesystem's device, `major:minor`.
    pub major: u32,
    pub minor: u32,
    /// The directory of that filesystem mounted here (`/` for its root).
    pub root: PathBuf,
    pub mount_point: PathBuf,
    /// Lot 355: the mount's own options (`ro`, `nosuid`, …), field 6.
    pub options: OsString,
    pub fstype: OsString,
    pub source: OsString,
    /// Lot 355: the superblock's options (`ro`, `user_id=1000`, …), the last
    /// field.
    pub super_options: OsString,
}

/// Lot 366 (the re-check of #573, btrfs): the file the LSM program
/// identified at an exec (`kernel`: its device in the kernel's form, its
/// inode) is the file `c` (its identity from the kernel's cache, reached
/// through the mount `c.mnt_id`, whose superblock's device and type
/// `mount` gives: `(kernel_dev, is btrfs)`): the same device and inode — or,
/// on btrfs, the same inode on that very mount of the file system the LSM
/// program named. The LSM program names a btrfs file by its subvolume's
/// device only when the btrfs module was loaded before the agent started
/// (its layout is read at the start); loaded later, by the file system's
/// own, where `statx` gives the subvolume's. The mount decides, as for the
/// exec pumps' judge (`sensors::pump_reads::Judge`), never the device
/// alone, and the identity does not hang on the order the two started in.
pub fn same_exec_file(
    kernel: (u64, u64),
    c: &antitamper_bpf::kernel_roots::Cached,
    mount: Option<(u64, bool)>,
) -> bool {
    if (c.dev, c.ino) == kernel {
        return true;
    }
    c.ino == kernel.1 && mount.is_some_and(|(dev, btrfs)| btrfs && dev == kernel.0)
}

impl MountEntry {
    /// The superblock's device in the kernel's form and whether it is
    /// btrfs ([`same_exec_file`]).
    pub fn device_and_btrfs(&self) -> (u64, bool) {
        (
            self.kernel_dev(),
            self.fstype.as_encoded_bytes() == b"btrfs",
        )
    }

    /// `major:minor`, as the table spells it.
    pub fn dev(&self) -> String {
        format!("{}:{}", self.major, self.minor)
    }

    /// The same filesystem (superblock) as `other`.
    pub fn same_dev(&self, other: &MountEntry) -> bool {
        self.major == other.major && self.minor == other.minor
    }

    /// Lot 355: the superblock is read-only (`ro` among its options): no
    /// mount of it writes, whatever the mount's own options.
    pub fn read_only_super(&self) -> bool {
        has_option(&self.super_options, b"ro")
    }

    /// Lot 355: the value of the superblock's option `name=` (`user_id`),
    /// when it is there once.
    pub fn super_option(&self, name: &str) -> Option<&[u8]> {
        let mut found = self
            .super_options
            .as_bytes()
            .split(|b| *b == b',')
            .filter_map(|o| o.strip_prefix(name.as_bytes())?.strip_prefix(b"="));
        let first = found.next()?;
        found.next().is_none().then_some(first)
    }
}

/// `option` is one of the comma-separated `options`.
fn has_option(options: &OsStr, option: &[u8]) -> bool {
    options
        .as_bytes()
        .split(|b| *b == b',')
        .any(|o| o == option)
}

/// A line that is not in the kernel's shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed {
    /// Its number, from 1.
    pub line: usize,
    /// Its fifth field as a mount point, when that field is there and is an
    /// absolute path.
    pub mount_point: Option<PathBuf>,
    pub why: &'static str,
}

/// A parsed `mountinfo` table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountTable {
    /// The well-formed lines, in order.
    pub entries: Vec<MountEntry>,
    /// The others.
    pub malformed: Vec<Malformed>,
}

impl MountTable {
    /// The mount `m` sits on (its parent, by id), when the table has it.
    pub fn parent_of(&self, m: &MountEntry) -> Option<&MountEntry> {
        self.entries
            .iter()
            .find(|p| p.id == m.parent && p.id != m.id)
    }
}

/// The table at `path`, read as bytes (`std::fs::read`).
pub fn read(path: &Path) -> std::io::Result<MountTable> {
    read_bytes(path).map(|b| parse(&b))
}

/// The largest mount table read (a container host's tens of thousands of
/// mounts fit).
pub const MOUNTINFO_MAX: u64 = 64 << 20;

/// Lot 353: the bytes of a mount table (`/proc/<pid>/mountinfo`), read
/// beneath the `/proc` root the start anchored
/// ([`antitamper_bpf::kernel_roots`]) — a FUSE mounted over `/proc` since
/// is not walked.
pub fn read_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    antitamper_bpf::kernel_roots::read(path, MOUNTINFO_MAX)
}

/// Every line of `text` ([`MountTable`]); a last line without its newline
/// is read as well, an empty one is not a line.
pub fn parse(text: &[u8]) -> MountTable {
    let mut table = MountTable::default();
    for (i, line) in text.split(|b| *b == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        match parse_line(line) {
            Ok(m) => table.entries.push(m),
            Err(why) => table.malformed.push(Malformed {
                line: i + 1,
                mount_point: line
                    .split(|b| *b == b' ')
                    .nth(4)
                    .map(unescape)
                    .filter(|p| p.is_absolute()),
                why,
            }),
        }
    }
    table
}

fn parse_line(line: &[u8]) -> Result<MountEntry, &'static str> {
    // id parent major:minor root mount_point opts [optional…] - fstype source superopts
    let fields: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
    // Lot 311 (the review of #538, F2): the separator is the FIRST field
    // `-` from the seventh on — the optional fields (`shared:N`,
    // `master:N`, `propagate_from:N`, `unbindable`) are never `-`, but the
    // source after it may be: `fusermount3 -o fsname=-` makes it `-`, and
    // an empty `fsname=` makes it empty (the kernel then writes two spaces
    // in a row). Both are a mount, read as such; refused, they took a
    // user's mount out of every table that judges it.
    let Some(sep) = fields
        .iter()
        .enumerate()
        .position(|(i, f)| i >= 6 && *f == b"-")
    else {
        return Err("no `-` separator after the mount options");
    };
    if fields.len() != sep + 4 {
        return Err("not the filesystem type, the source and the super options after `-`");
    }
    if fields
        .iter()
        .enumerate()
        .any(|(i, f)| f.is_empty() && i != sep + 2)
    {
        return Err("an empty field (two spaces in a row)");
    }
    let id = number(fields[0]).ok_or("the mount id is not a number")?;
    let parent = number(fields[1]).ok_or("the parent id is not a number")?;
    let (major, minor) = device(fields[2]).ok_or("the device is not major:minor")?;
    let root = unescape(fields[3]);
    let mount_point = unescape(fields[4]);
    // lot 369 (the soak of rc5: a degradation at every container's start
    // and stop): a namespace file bound somewhere (`nsfs`: docker's
    // `/run/docker/netns/<id>`, `ip netns add`) shows its namespace as its
    // root — `net:[4026532613]`, the kernel's own name for it, no path
    let ns_root = fields[sep + 1] == b"nsfs" && is_namespace_name(fields[3]);
    if !(root.is_absolute() || ns_root) || !mount_point.is_absolute() {
        return Err("a path that is not absolute");
    }
    Ok(MountEntry {
        id,
        parent,
        major,
        minor,
        root,
        mount_point,
        options: OsString::from_vec(unescape_bytes(fields[5])),
        fstype: OsString::from_vec(unescape_bytes(fields[sep + 1])),
        source: OsString::from_vec(unescape_bytes(fields[sep + 2])),
        super_options: OsString::from_vec(unescape_bytes(fields[sep + 3])),
    })
}

/// Lot 369: `b` is the name nsfs gives a namespace (`ns_dname`:
/// `<type>:[<inode>]`, the type lowercase letters and `_`).
fn is_namespace_name(b: &[u8]) -> bool {
    let Some(open) = b.iter().position(|c| *c == b':') else {
        return false;
    };
    let (kind, rest) = (&b[..open], &b[open + 1..]);
    !kind.is_empty()
        && kind.iter().all(|c| c.is_ascii_lowercase() || *c == b'_')
        && rest.len() > 2
        && rest[0] == b'['
        && rest[rest.len() - 1] == b']'
        && rest[1..rest.len() - 1].iter().all(u8::is_ascii_digit)
}

fn number<T: std::str::FromStr>(b: &[u8]) -> Option<T> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

fn device(b: &[u8]) -> Option<(u32, u32)> {
    let colon = b.iter().position(|c| *c == b':')?;
    Some((number(&b[..colon])?, number(&b[colon + 1..])?))
}

/// `field` with every `\ooo` (three octal digits, a byte) turned back into
/// its byte; a backslash not followed by three octal digits is kept.
fn unescape_bytes(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\' && i + 4 <= field.len() {
            let oct = &field[i + 1..i + 4];
            if oct.iter().all(|d| (b'0'..=b'7').contains(d)) {
                let v = oct.iter().fold(0u32, |a, d| a * 8 + u32::from(d - b'0'));
                if let Ok(byte) = u8::try_from(v) {
                    out.push(byte);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(field[i]);
        i += 1;
    }
    out
}

fn unescape(field: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(&unescape_bytes(field)))
}

/// Lot 311 (the review of #538, F1): a FUSE filesystem's type — `fuse`,
/// `fuseblk`, `fuse.<name>`. Its daemon, the mount's user, answers every
/// `stat` of it (the root's inode number included: the kernel takes it from
/// each answer) and may not answer at all: such a mount is told by its type
/// and its device, never by a root key read from it.
pub fn is_fuse(fstype: &OsStr) -> bool {
    let t = fstype.as_bytes();
    t == b"fuse" || t == b"fuseblk" || t.starts_with(b"fuse.")
}

impl MountEntry {
    /// The device in the kernel's encoding (`MKDEV`: major << 20 | minor),
    /// as the BPF records and the inode keys carry it.
    pub fn kernel_dev(&self) -> u64 {
        (u64::from(self.major) << 20) | u64::from(self.minor)
    }

    /// Lot 311 (the review of #538, F1 and F7): the root this mount shows
    /// at its mount point — `(kernel dev, inode)` — read without following
    /// a link (`O_PATH | O_NOFOLLOW | O_DIRECTORY`: a mount point a user
    /// replaced by a link to another filesystem's root is not read through
    /// it), and only while it is this mount's device (btrfs excepted: a
    /// subvolume shows a device of its own). `None` for a FUSE mount
    /// ([`is_fuse`]: never `stat`ed — its daemon names the root and may
    /// stall the caller) and for a mount point that does not show it.
    ///
    /// Lot 353 (pre-alpha Phase 3, X6): a mount point under a kernel view is
    /// opened beneath the root the agent's start anchored, and the open
    /// directory is `stat`ed from the kernel's cache (`AT_STATX_DONT_SYNC`):
    /// a FUSE mounted over this mount's point since (over `/sys/fs/cgroup`,
    /// `/tmp`) is what the path reaches then, and its daemon was asked
    /// (`FUSE_GETATTR`, `FUSE_STATX`) and never answered — now it is never
    /// asked, and its device is not this mount's: `None`. Read by
    /// [`dir_identity`]: a file system on the way never holds the caller.
    pub fn root_key(&self) -> Option<(u64, u64)> {
        if is_fuse(&self.fstype) {
            return None;
        }
        let (dev, ino, mode) = dir_identity(
            &self.mount_point,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY,
        )?;
        if mode & libc::S_IFMT != libc::S_IFDIR {
            return None;
        }
        if dev != self.kernel_dev() && self.fstype.as_bytes() != b"btrfs" {
            return None;
        }
        Some((dev, ino))
    }
}

/// How long a read of a mount's root on its helper is waited for, by every
/// caller that asks for it meanwhile.
const ROOTS_WAIT: std::time::Duration = std::time::Duration::from_millis(100);
/// The reads past [`ROOTS_WAIT`] that may stand at once: past them, a read
/// of another root is refused at once.
const ROOTS_LATE_MAX: usize = 4;

/// The mount roots' reader of what the kernel's path cache does not give:
/// the reads past their deadline, and one in progress for each thread that
/// reads mount roots (the sensors' pumps, the exec guards' controllers:
/// fewer than 12), at most.
static ROOTS_READER: std::sync::LazyLock<crate::state_read::TimedReader> =
    std::sync::LazyLock::new(|| {
        crate::state_read::TimedReader::new(ROOTS_WAIT, ROOTS_LATE_MAX + 12)
    });

type Identity = (u64, u64, u32);

/// A read of a mount's root on [`ROOTS_READER`]: when it began, and its
/// answer once it ended, for every caller that asked meanwhile.
struct Pending {
    began: std::time::Instant,
    answer: parking_lot::Mutex<Option<Option<Identity>>>,
    ended: parking_lot::Condvar,
}

/// The reads under way, one per path and flags.
type InFlight = std::collections::BTreeMap<(PathBuf, i32), std::sync::Arc<Pending>>;
static ROOTS_IN_FLIGHT: parking_lot::Mutex<InFlight> =
    parking_lot::Mutex::new(std::collections::BTreeMap::new());
/// Its callers include the exec pumps, which never write the audit log.
static ROOTS_UNANSWERED: parking_lot::Mutex<crate::state_read::Condition> =
    parking_lot::Mutex::new(crate::state_read::Condition::deferred(
        "mount_roots_unanswered",
        std::time::Duration::from_secs(60),
        1,
    ));

/// The reads in `reads` past their deadline.
fn late(reads: &InFlight) -> usize {
    reads
        .values()
        .filter(|r| r.began.elapsed() >= ROOTS_WAIT)
        .count()
}

/// The device (the kernel's encoding), inode and mode of what `path`
/// reaches opened with `flags`, never waiting on a file system: from the
/// kernel's path cache, or else on a helper ([`ROOTS_READER`]) within
/// [`ROOTS_WAIT`] — one read per path at a time, its answer shared by the
/// callers that ask meanwhile, so that one mount that does not answer
/// holds one helper. A read past its deadline is a signed degradation
/// until none is left.
pub fn dir_identity(path: &Path, flags: i32) -> Option<Identity> {
    use antitamper_bpf::kernel_roots as kr;
    let id = match kr::open_cached(path, flags).and_then(|f| kr::stat_cached(&f)) {
        Ok(id) => Some(id),
        Err(_) => read_bounded(path, flags),
    };
    if late(&ROOTS_IN_FLIGHT.lock()) == 0 {
        ROOTS_UNANSWERED.lock().ended();
    }
    id
}

/// A read's end: its key free again, its answer (`None`: it never ran, the
/// callers wait out its deadline) handed to the callers that wait for it.
struct Ended {
    key: (PathBuf, i32),
    read: std::sync::Arc<Pending>,
    got: Option<Option<Identity>>,
}

impl Drop for Ended {
    fn drop(&mut self) {
        ROOTS_IN_FLIGHT.lock().remove(&self.key);
        *self.read.answer.lock() = self.got;
        self.read.ended.notify_all();
    }
}

/// [`dir_identity`]'s read on its helper: today's, by path (beneath its
/// view, a crossing bounded), the identity from the kernel's cache. A read
/// of the same path and flags under way is waited for, never started again.
fn read_bounded(path: &Path, flags: i32) -> Option<Identity> {
    use antitamper_bpf::kernel_roots as kr;
    let key = (path.to_path_buf(), flags);
    let mut reads = ROOTS_IN_FLIGHT.lock();
    let read = match reads.get(&key) {
        Some(read) => {
            let read = std::sync::Arc::clone(read);
            drop(reads);
            read
        }
        None => {
            let n = late(&reads);
            if n >= ROOTS_LATE_MAX {
                drop(reads);
                return unanswered(format!(
                    "the root of the mount at {}: not read — {n} earlier reads have not \
                     answered",
                    path.display()
                ));
            }
            let read = std::sync::Arc::new(Pending {
                began: std::time::Instant::now(),
                answer: parking_lot::Mutex::new(None),
                ended: parking_lot::Condvar::new(),
            });
            reads.insert(key.clone(), std::sync::Arc::clone(&read));
            drop(reads);
            let what = format!("the root of the mount at {}", path.display());
            let mut ended = Ended {
                key,
                read: std::sync::Arc::clone(&read),
                got: None,
            };
            // `ended` goes with the read: the path is free again once it answers
            let _ = ROOTS_READER.run(&what, move || {
                let f = kr::open_crossing(&ended.key.0, flags);
                ended.got = Some(f.and_then(|f| kr::stat_cached(&f)).ok());
                drop(ended);
            });
            read
        }
    };
    let mut answer = read.answer.lock();
    let until = read.began + ROOTS_WAIT;
    while answer.is_none() && !read.ended.wait_until(&mut answer, until).timed_out() {}
    let got = *answer;
    drop(answer);
    got.unwrap_or_else(|| {
        unanswered(format!(
            "the root of the mount at {} did not answer within {} ms",
            path.display(),
            ROOTS_WAIT.as_millis()
        ))
    })
}

/// A mount's root not read: signed, once while it holds.
fn unanswered(why: String) -> Option<Identity> {
    let mut c = ROOTS_UNANSWERED.lock();
    if !c.holding() {
        c.holds(format!(
            "{why} — a mount's root not read while the file system on the way to it does not \
             answer: its files are reported without their path, and it is no guarded root of \
             the exec quarantine meanwhile"
        ));
    }
    None
}

/// Whether `m` is a bind of a directory onto itself (lab PR 265): the mount
/// it sits on (`parent`) is of the same filesystem and shows, at `m`'s
/// mount point, the directory `m` mounts — `m`'s root is the parent's root
/// joined with the path from the parent's mount point to `m`'s, compared by
/// component. What the unit's `ReadWritePaths=` and `RuntimeDirectory=`
/// make in the agent's namespace, on any layout.
pub fn is_self_bind(m: &MountEntry, parent: &MountEntry) -> bool {
    let Ok(rel) = m.mount_point.strip_prefix(&parent.mount_point) else {
        return false;
    };
    m.same_dev(parent) && m.root == parent.root.join(rel)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(s: &str) -> MountTable {
        parse(s.as_bytes())
    }

    #[test]
    fn a_kernel_line_is_read_field_by_field() {
        let t = line(
            "566 539 252:1 /etc/northnarrow /etc/northnarrow rw,nosuid,relatime shared:276 master:1 - ext4 /dev/vda1 rw,discard\n",
        );
        assert!(t.malformed.is_empty(), "{:?}", t.malformed);
        let m = &t.entries[0];
        assert_eq!((m.id, m.parent, m.major, m.minor), (566, 539, 252, 1));
        assert_eq!(m.root, Path::new("/etc/northnarrow"));
        assert_eq!(m.mount_point, Path::new("/etc/northnarrow"));
        assert_eq!(
            (m.fstype.as_os_str(), m.source.as_os_str()),
            (OsStr::new("ext4"), OsStr::new("/dev/vda1"))
        );
        assert_eq!(m.dev(), "252:1");
        // no optional field, no final newline
        let t = line("29 1 252:1 / / rw - ext4 /dev/vda1 rw");
        assert_eq!(t.entries.len(), 1);
    }

    /// Review of #468 R1: the kernel escapes only space, tab, newline and
    /// backslash; every other byte — U+00A0, U+2028, a byte that is not
    /// UTF-8 — is a byte of the path, never a field separator, and nothing
    /// is lost.
    #[test]
    fn only_the_ascii_space_separates_and_every_byte_is_kept() {
        let mut text = Vec::new();
        text.extend_from_slice(
            b"413 235 8:48 /tmp/fake\xc2\xa0/x /tmp/state rw - ext4 /dev/sdd rw\n",
        );
        text.extend_from_slice(
            b"414 235 8:48 /a\xe2\x80\xa8b /c\\011d\\012e\\134f\\040g rw - ext4 /dev/sdd rw\n",
        );
        text.extend_from_slice(b"415 235 0:90 / /tmp/other\xff rw - tmpfs t\xff rw\n");
        let t = parse(&text);
        assert!(t.malformed.is_empty(), "{:?}", t.malformed);
        assert_eq!(
            t.entries[0].root.as_os_str().as_bytes(),
            b"/tmp/fake\xc2\xa0/x"
        );
        assert_eq!(t.entries[0].mount_point, Path::new("/tmp/state"));
        assert_eq!(t.entries[1].root.as_os_str().as_bytes(), b"/a\xe2\x80\xa8b");
        assert_eq!(
            t.entries[1].mount_point.as_os_str().as_bytes(),
            b"/c\td\ne\\f g"
        );
        assert_eq!(
            t.entries[2].mount_point.as_os_str().as_bytes(),
            b"/tmp/other\xff"
        );
        assert_eq!(t.entries[2].source.as_bytes(), b"t\xff");
    }

    /// A line not in the kernel's shape is kept apart, with its mount point
    /// when that field reads as an absolute path.
    #[test]
    fn a_line_not_in_the_kernels_shape_is_kept_apart() {
        for (text, mp) in [
            ("x 1 252:1 / /etc/northnarrow rw - ext4 /dev/vda1 rw", true),
            ("29 1 2521 / /etc/northnarrow rw - ext4 /dev/vda1 rw", true),
            ("29 1 252:1 / /etc/northnarrow rw ext4 /dev/vda1 rw", true),
            (
                "29 1 252:1 / /etc/northnarrow rw - - ext4 /dev/vda1 rw",
                true,
            ),
            ("29 1 252:1 / /etc/northnarrow rw - ext4 /dev/vda1", true),
            (
                "29 1 252:1 /  /etc/northnarrow rw - ext4 /dev/vda1 rw",
                false,
            ),
            (
                "29 1 252:1 relative /etc/northnarrow rw - ext4 /dev/vda1 rw",
                true,
            ),
            ("29 1", false),
        ] {
            let t = line(text);
            assert!(t.entries.is_empty(), "{text}");
            assert_eq!(t.malformed.len(), 1, "{text}");
            assert_eq!(
                t.malformed[0].mount_point.as_deref() == Some(Path::new("/etc/northnarrow")),
                mp,
                "{text}: {:?}",
                t.malformed[0]
            );
        }
    }

    /// Lot 369 (the soak of rc5, Debian 13: `mount_table_rows` degraded and
    /// the capability manifest changed at every container's start and
    /// stop): a namespace file bound by docker (`/run/docker/netns/<id>`)
    /// or `ip netns` is an nsfs mount whose root is the namespace's name,
    /// `net:[4026532613]` — a mount, read as such. A root of that shape on
    /// any other file system, or nsfs with a root of any other shape, or a
    /// relative mount point, stays a line not in the kernel's shape. Fails
    /// on main (kept apart).
    #[test]
    fn a_namespace_file_bound_by_docker_is_a_mount() {
        for (text, root) in [
            (
                "612 29 0:4 net:[4026532613] /run/docker/netns/1b6151116fd1 rw shared:263 - nsfs nsfs rw",
                "net:[4026532613]",
            ),
            (
                "613 29 0:4 pid_for_children:[4026532700] /run/x/pidns rw - nsfs nsfs rw",
                "pid_for_children:[4026532700]",
            ),
        ] {
            let t = line(text);
            assert!(t.malformed.is_empty(), "{text}: {:?}", t.malformed);
            assert_eq!(t.entries[0].root, Path::new(root));
            assert_eq!(t.entries[0].fstype, "nsfs");
        }
        for text in [
            "614 29 0:4 net:[4026532613] /run/x rw - tmpfs tmpfs rw",
            "615 29 0:4 net:[40265x] /run/x rw - nsfs nsfs rw",
            "616 29 0:4 Net:[1] /run/x rw - nsfs nsfs rw",
            "617 29 0:4 net:[] /run/x rw - nsfs nsfs rw",
            "618 29 0:4 net:[1] run/x rw - nsfs nsfs rw",
            "619 29 0:4 relative /run/x rw - nsfs nsfs rw",
        ] {
            let t = line(text);
            assert!(t.entries.is_empty(), "{text}");
            assert_eq!(t.malformed.len(), 1, "{text}");
        }
    }

    /// Lot 311 (the review of #538, F2): a source `-` (`fusermount3 -o
    /// fsname=-`) and an empty source (the kernel writes two spaces) are
    /// mounts, read as such — refused, a user's mount left every table.
    #[test]
    fn a_source_that_is_a_dash_or_empty_is_a_mount() {
        for (text, source) in [
            (
                "57 29 0:44 / /home/u/mnt rw,nosuid,nodev shared:5 - fuse.x - rw,user_id=1000",
                "-",
            ),
            (
                "58 29 0:45 / /tmp/x rw,nosuid,nodev - tmpfs  rw,size=1024k",
                "",
            ),
            ("59 29 0:46 / /dev/shm/y rw - fuse - rw", "-"),
        ] {
            let t = line(text);
            assert!(t.malformed.is_empty(), "{text}: {:?}", t.malformed);
            assert_eq!(t.entries.len(), 1, "{text}");
            assert_eq!(t.entries[0].source, OsStr::new(source), "{text}");
        }
        // an empty field anywhere else is still not the kernel's shape
        let t = line("57 29 0:44  /home/u/mnt rw - fuse.x x rw");
        assert!(t.entries.is_empty());
    }

    /// Lot 353 (named, pre-alpha Phase 3 X6 on 6.12 and 5.15): the root key
    /// of the cgroup2 mount is read beneath the root the start anchored and
    /// from the kernel's cache — a mount laid over `/sys/fs/cgroup` since
    /// (the FUSE the open sensor's and the exec quarantine's mount rounds
    /// asked `FUSE_STATX` / `FUSE_GETATTR`, held) is never what it reads:
    /// the key stays the cgroup2 root's (rc2 opened the cover by path and
    /// found another device). So does `/proc`'s, read from the path cache
    /// beneath its view. In a user and mount namespace of a child, skipped
    /// where the host refuses one.
    #[test]
    fn a_root_key_is_not_read_through_a_mount_laid_over_it() {
        // lot M16: its namespace child forks in a test process of its own
        if !crate::fuse_testing::alone() {
            return;
        }
        let _ = antitamper_bpf::kernel_roots::init();
        let table = read(Path::new("/proc/self/mountinfo")).unwrap();
        // the cgroup2 root and (beneath its view too) `/proc`'s
        let views = [("/sys/fs/cgroup", "cgroup2"), ("/proc", "proc")];
        let mut covered = Vec::new();
        for (point, fstype) in views {
            let Some(m) = table
                .entries
                .iter()
                .find(|m| m.mount_point == Path::new(point) && m.fstype == fstype)
                .cloned()
            else {
                return; // no cgroup2 root at /sys/fs/cgroup here
            };
            // read as the helper of `dir_identity` reads it, here: a forked
            // child has none of its parent's threads, the helper among them
            let Some(want) = antitamper_bpf::kernel_roots::open_crossing(
                &m.mount_point,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY,
            )
            .and_then(|f| antitamper_bpf::kernel_roots::stat_cached(&f))
            .ok()
            .filter(|(dev, ..)| *dev == m.kernel_dev())
            .map(|(dev, ino, _)| (dev, ino)) else {
                return; // a cgroup namespace's view: no key to compare
            };
            covered.push((m, want));
        }
        // SAFETY: fork; the child mounts in namespaces of its own and _exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // lot M13: a child held (a lock another test's thread held at
            // the fork) ends, failing its test, never holding the run
            // SAFETY: alarm has no preconditions.
            unsafe { libc::alarm(60) };
            let over = |p: &std::ffi::CStr| {
                // SAFETY: NUL-terminated strings, the child's own namespace.
                unsafe {
                    libc::mount(
                        c"none".as_ptr(),
                        p.as_ptr(),
                        c"tmpfs".as_ptr(),
                        0,
                        std::ptr::null(),
                    )
                }
            };
            // SAFETY: the child's own namespaces; NUL-terminated strings.
            let rc = unsafe {
                if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0
                    || libc::mount(
                        std::ptr::null(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    ) != 0
                    || over(c"/sys/fs/cgroup") != 0
                    || over(c"/proc") != 0
                {
                    99
                } else if covered.iter().all(|(m, want)| m.root_key() == Some(*want)) {
                    0
                } else {
                    10
                }
            };
            // SAFETY: _exit in the child.
            unsafe { libc::_exit(rc) };
        }
        let mut status = 0;
        // SAFETY: waiting for our own child.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status), "child status {status:#x}");
        match libc::WEXITSTATUS(status) {
            0 | 99 => {}
            rc => panic!("the child failed with {rc}"),
        }
    }

    /// Lot 311 (the review of #538, F1, F7): a FUSE mount is told by its
    /// type and never `stat`ed; another mount's root is read without
    /// following a link, and only while it shows the mount's device.
    #[test]
    fn a_root_key_is_read_without_a_link_and_never_from_fuse() {
        use std::os::unix::fs::MetadataExt;
        for t in ["fuse", "fuseblk", "fuse.sshfs", "fuse.rev538"] {
            assert!(is_fuse(OsStr::new(t)), "{t}");
        }
        for t in ["fusectl", "tmpfs", "ext4", "fuse_"] {
            assert!(!is_fuse(OsStr::new(t)), "{t}");
        }
        let d = tempfile::tempdir().unwrap();
        let st = std::fs::metadata(d.path()).unwrap();
        let (maj, min) = (libc::major(st.dev()), libc::minor(st.dev()));
        let row = |mp: &Path, fstype: &str, minor: u32| {
            let text = format!(
                "40 22 {maj}:{minor} / {} rw - {fstype} x rw\n",
                mp.display()
            );
            parse(text.as_bytes()).entries.remove(0)
        };
        let key = (u64::from(maj) << 20 | u64::from(min), st.ino());
        assert_eq!(row(d.path(), "ext4", min).root_key(), Some(key));
        assert_eq!(
            row(d.path(), "fuse.x", min).root_key(),
            None,
            "FUSE: never stat'ed"
        );
        assert_eq!(
            row(d.path(), "ext4", min + 1).root_key(),
            None,
            "another device"
        );
        assert_eq!(
            row(d.path(), "btrfs", min + 1).root_key(),
            Some(key),
            "a subvolume"
        );
        let link = d.path().join("link");
        std::os::unix::fs::symlink("/", &link).unwrap();
        assert_eq!(
            row(&link, "ext4", min).root_key(),
            None,
            "a link is not followed"
        );
    }

    #[test]
    fn octal_escapes_are_bytes_and_a_lone_backslash_stays() {
        assert_eq!(unescape_bytes(b"\\040\\011\\012\\134\\377"), b" \t\n\\\xff");
        assert_eq!(unescape_bytes(b"a\\b\\08\\"), b"a\\b\\08\\");
    }

    #[test]
    fn a_self_bind_is_the_same_directory_of_the_same_filesystem() {
        let t = line(
            "29 1 252:1 / / rw - ext4 /dev/vda1 rw
701 29 252:1 /etc/northnarrow /etc/northnarrow rw - ext4 /dev/vda1 rw
702 29 252:1 /srv/copy/northnarrow /etc/northnarrow rw - ext4 /dev/vda1 rw
703 29 7:0 /etc/northnarrow /etc/northnarrow rw - ext4 /dev/loop0 rw
",
        );
        let root = &t.entries[0];
        assert!(is_self_bind(&t.entries[1], root));
        assert!(
            !is_self_bind(&t.entries[2], root),
            "the same basename, another directory"
        );
        assert!(
            !is_self_bind(&t.entries[3], root),
            "the same path, another filesystem"
        );
        assert_eq!(t.parent_of(&t.entries[1]), Some(root));
    }

    /// Lot 355: a mount's own options and its superblock's are read apart:
    /// an AppImage's mount is `ro` in both, its user is the super option
    /// `user_id=` (once), and a `ro` bind of a writable superblock is not a
    /// read-only superblock.
    #[test]
    fn mount_and_super_options_are_read_apart() {
        let t = parse(
            b"61 30 0:52 / /tmp/.mount_App1x ro,nosuid,nodev,relatime shared:9 - fuse.App.AppImage App.AppImage ro,user_id=1000,group_id=1000\n\
              62 30 0:53 / /tmp/m ro,nosuid - fuse.x x rw,user_id=1000,user_id=0\n",
        );
        assert!(t.malformed.is_empty(), "{:?}", t.malformed);
        let (app, bind) = (&t.entries[0], &t.entries[1]);
        assert_eq!(app.options, OsStr::new("ro,nosuid,nodev,relatime"));
        assert!(app.read_only_super());
        assert_eq!(app.super_option("user_id"), Some(&b"1000"[..]));
        assert_eq!(app.super_option("group_id"), Some(&b"1000"[..]));
        assert_eq!(app.super_option("user"), None, "a prefix is no name");
        assert!(!bind.read_only_super(), "a ro mount of a rw superblock");
        assert_eq!(bind.super_option("user_id"), None, "named twice: not known");
        // an option that only starts like `ro` is not it
        let t = parse(b"63 30 0:54 / /tmp/n rw - fuse.x x rw,rootmode=40000,user_id=1000\n");
        assert!(!t.entries[0].read_only_super());
    }

    /// A mount root the kernel's path cache does not give (a name below
    /// `/sys` or `/proc/sys`: kernfs and procfs revalidate every one) is
    /// read all the same, on the helper.
    #[test]
    fn a_root_the_path_cache_does_not_give_is_read_on_the_helper() {
        use antitamper_bpf::kernel_roots as kr;
        let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY;
        let table = read(Path::new("/proc/self/mountinfo")).unwrap();
        let mut checked = 0;
        for m in table.entries.iter().filter(|m| !is_fuse(&m.fstype)) {
            if kr::open_cached(&m.mount_point, flags).is_ok() {
                continue;
            }
            let Some((dev, ino, _)) = kr::open_crossing(&m.mount_point, flags)
                .and_then(|f| kr::stat_cached(&f))
                .ok()
                .filter(|(dev, ..)| *dev == m.kernel_dev())
            else {
                continue;
            };
            // twice: its first read done, the path is free again
            for _ in 0..2 {
                assert_eq!(
                    m.root_key(),
                    Some((dev, ino)),
                    "{}",
                    m.mount_point.display()
                );
            }
            checked += 1;
        }
        if checked == 0 {
            crate::fuse_testing::missing("no mount here whose root the path cache refuses");
        }
    }

    /// A mount whose point a FUSE that answers nothing covers (laid over
    /// its parent): its root is not waited for — `None` within the
    /// helper's 100 ms, signed — however many such mounts; a mount the
    /// path cache gives is read meanwhile, the helpers all held; the
    /// condition stands, past its hold, until no read is late.
    #[test]
    fn a_root_behind_a_file_system_that_does_not_answer_is_not_waited_for() {
        if !crate::fuse_testing::alone() {
            return;
        }
        let _ = antitamper_bpf::kernel_roots::views();
        let rc = crate::fuse_testing::in_userns(|| {
            // SAFETY: alarm has no preconditions.
            unsafe { libc::alarm(40) };
            let base = std::env::temp_dir().join(format!("nn-roots-{}", std::process::id()));
            let points: Vec<PathBuf> = (0..6).map(|i| base.join(format!("covered/{i}"))).collect();
            let free = base.join("free");
            for p in points.iter().chain([&free]) {
                let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
                // SAFETY: NUL-terminated strings, the child's own namespace.
                let mounted = std::fs::create_dir_all(p).is_ok()
                    && unsafe {
                        libc::mount(
                            c"none".as_ptr(),
                            c.as_ptr(),
                            c"tmpfs".as_ptr(),
                            0,
                            std::ptr::null(),
                        )
                    } == 0;
                if !mounted {
                    return 99;
                }
            }
            let table = read(Path::new("/proc/self/mountinfo")).unwrap();
            let entry = |p: &PathBuf| table.entries.iter().find(|m| &m.mount_point == p).cloned();
            let (Some(covered), Some(free)) = (
                points.iter().map(entry).collect::<Option<Vec<_>>>(),
                entry(&free),
            ) else {
                return 98;
            };
            let Some(fuse) = crate::fuse_testing::smart_fuse_over(&base.join("covered"), 0) else {
                return 99;
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let _ = std::thread::Builder::new().spawn(move || {
                // the first point asked again while its read is held: no
                // other helper taken
                let again = [covered[0].clone(), covered[0].clone()];
                for m in again.iter().chain(&covered) {
                    let t0 = std::time::Instant::now();
                    let key = m.root_key();
                    let signed = ROOTS_UNANSWERED.lock().holding();
                    let _ = tx.send((
                        key.is_none() && signed,
                        t0.elapsed(),
                        ROOTS_READER.unanswered(),
                    ));
                }
                let _ = tx.send((free.root_key().is_some(), std::time::Duration::ZERO, 0));
            });
            let mut rc = 0;
            for i in 0..9 {
                match rx.recv_timeout(std::time::Duration::from_secs(2)) {
                    // four late, the next points are refused at once
                    Ok((true, waited, held))
                        if waited < std::time::Duration::from_millis(300)
                            && (i != 2 || held == 1)
                            && (!(6..8).contains(&i)
                                || waited < std::time::Duration::from_millis(50)) => {}
                    Ok((ok, waited, held)) => {
                        eprintln!("answered {ok} in {waited:?}, {held} held");
                        rc = 10;
                    }
                    Err(_) => {
                        eprintln!("held by the FUSE that answers nothing");
                        rc = 5;
                        break;
                    }
                }
            }
            if rc == 0 && !ROOTS_UNANSWERED.lock().holding() {
                rc = 13; // the reads not waited for: signed
            }
            // past its hold, it stands while a read is late
            let Some(past) =
                std::time::Instant::now().checked_sub(std::time::Duration::from_secs(61))
            else {
                return 97;
            };
            ROOTS_UNANSWERED.lock().holds_at("late".into(), past);
            let root = || dir_identity(Path::new("/"), libc::O_PATH | libc::O_DIRECTORY);
            let _ = root();
            if rc == 0 && !ROOTS_UNANSWERED.lock().holding() {
                rc = 11;
            }
            drop(fuse);
            // the held reads fail with the connection: none left, withdrawn
            for _ in 0..100 {
                if late(&ROOTS_IN_FLIGHT.lock()) == 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let _ = root();
            if rc == 0 && ROOTS_UNANSWERED.lock().holding() {
                rc = 12;
            }
            rc
        });
        if let Some(rc) = crate::fuse_testing::ran(rc) {
            assert_eq!(rc, 0, "the child failed (see its line)");
        }
    }

    /// A root read with its last link followed and one without, at once:
    /// each gets its own answer, never the other's.
    #[test]
    fn a_read_that_follows_a_link_is_never_another_s_answer() {
        let p = Path::new("/sys/class/net/lo");
        let follow = libc::O_PATH | libc::O_DIRECTORY;
        let nofollow = follow | libc::O_NOFOLLOW;
        let want = dir_identity(p, follow);
        if want.is_none() {
            crate::fuse_testing::missing("no /sys/class/net/lo here");
            return;
        }
        assert_eq!(dir_identity(p, nofollow), None, "a link, not followed");
        let other =
            std::thread::spawn(move || (0..500).all(|_| dir_identity(p, nofollow).is_none()));
        assert!(
            (0..500).all(|_| dir_identity(p, follow) == want),
            "followed"
        );
        assert!(other.join().unwrap(), "not followed");
    }

    /// The tests that look at `mount_roots_unanswered`, one at a time.
    static CONDITION: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    /// `mount_roots_unanswered` past its hold ends at the next read once no
    /// read is late.
    #[test]
    fn mount_roots_unanswered_ends_at_a_read_once_none_is_late() {
        let _one = CONDITION.lock();
        let past = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(61))
            .expect("an uptime past a minute");
        ROOTS_UNANSWERED.lock().holds_at("a test's".into(), past);
        let _ = dir_identity(Path::new("/"), libc::O_PATH | libc::O_DIRECTORY);
        assert!(!ROOTS_UNANSWERED.lock().holding(), "withdrawn by the read");
    }

    /// Tables refreshed together (the exec pump's and the exec-check pump's
    /// on one exec), one pass each over the mounts whose roots the path
    /// cache refuses, 200 rounds: each root read is the one a read of its
    /// own gives — a read of the same root in progress is waited for, never
    /// refused, and its answer is had as soon as it is read; six tables,
    /// each from a place of its own in the list, read more roots at once
    /// than the late reads allowed — and nothing is signed.
    #[test]
    fn mount_roots_read_together_are_each_the_mount_s_own() {
        use antitamper_bpf::kernel_roots as kr;
        use std::sync::{Arc, Barrier};
        let _ = kr::init();
        let _one = CONDITION.lock();
        let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY;
        let table = read(Path::new("/proc/self/mountinfo")).unwrap();
        let want: Vec<(MountEntry, Option<(u64, u64)>)> = table
            .entries
            .iter()
            .filter(|m| !is_fuse(&m.fstype) && kr::open_cached(&m.mount_point, flags).is_err())
            .map(|m| {
                let own = kr::open_crossing(&m.mount_point, flags)
                    .and_then(|f| kr::stat_cached(&f))
                    .ok()
                    .filter(|(dev, _, mode)| {
                        (*dev == m.kernel_dev() || m.fstype == "btrfs")
                            && mode & libc::S_IFMT == libc::S_IFDIR
                    });
                (m.clone(), own.map(|(dev, ino, _)| (dev, ino)))
            })
            .collect();
        if want.is_empty() {
            crate::fuse_testing::missing("no mount here whose root the path cache refuses");
            return;
        }
        let want = Arc::new(want);
        for tables in [1usize, 2, 3, 6] {
            let barrier = Arc::new(Barrier::new(tables));
            let each: Vec<_> = (0..tables)
                .map(|t| {
                    let (want, barrier) = (Arc::clone(&want), Arc::clone(&barrier));
                    let from = if tables > 3 {
                        t * want.len() / tables
                    } else {
                        0
                    };
                    std::thread::spawn(move || {
                        let (mut unlike, mut slow) = (0, 0);
                        for _ in 0..200 {
                            barrier.wait();
                            let t0 = std::time::Instant::now();
                            let mut pass = want.iter().cycle().skip(from).take(want.len());
                            unlike += usize::from(pass.any(|(m, k)| m.root_key() != *k));
                            slow += usize::from(t0.elapsed() >= ROOTS_WAIT);
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                        (unlike, slow)
                    })
                })
                .collect();
            let got: Vec<(usize, usize)> = each.into_iter().map(|h| h.join().unwrap()).collect();
            assert!(
                got.iter().all(|(unlike, slow)| *unlike == 0 && *slow <= 20),
                "{tables} tables: (rounds with a root unlike its own read, rounds as long as a \
                 read's deadline) per table: {got:?}"
            );
        }
        assert!(!ROOTS_UNANSWERED.lock().holding(), "nothing signed");
    }
}
