//! The dynamic loader's preload list (`/etc/ld.so.preload`) read as the
//! loader reads it, for the three that judge it: the watchdog's respawn
//! gate (lot 374: a list new or changed while the role is vacated holds the
//! successor's start), `nn-admin host-check` and `install.sh`'s preflight
//! (lot 377: a host whose list makes every program load a library cannot
//! run the agent — the start check of the agent and of the watchdog,
//! [`crate::start_check`], refuses an executable mapping of a library the
//! release does not link). `install.sh` keeps a shell copy of
//! [`preload_names`] and [`candidates`] (`preload_check`), tested on the
//! same cases.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::kernel_roots::{self, Cached};

/// The dynamic loader's preload list, read by every dynamically linked
/// start.
pub const PRELOAD_PATH: &str = "/etc/ld.so.preload";
/// The most of it read (far above any real list).
pub const PRELOAD_MAX: u64 = 64 << 10;

/// The list at `path` as the loader reads it (symbolic links followed),
/// never blocking on a FIFO: a regular file only, at most [`PRELOAD_MAX`]
/// bytes. `NotFound` when there is none; any other error when it cannot be
/// read as a list (a FIFO, a socket, a device, a directory, too large).
pub fn read_list(path: &Path) -> std::io::Result<Vec<u8>> {
    read_judged(Path::new("/"), &path.to_string_lossy(), PRELOAD_MAX)
}

/// Lot 2.7: the regular file at `path` below `root` read, at most
/// `max` bytes — reached by [`walk_asked`] (nothing asked of a file
/// system that may not answer), its kind told by the walk before it is
/// opened for reading (never a FIFO waited on, a device opened), then
/// read through the walked descriptor (the same inode). `NotFound` when
/// there is none.
fn read_judged(root: &Path, path: &str, max: u64) -> std::io::Result<Vec<u8>> {
    read_judged_with(root, path, max, &mut Mounts::read()?)
}

fn read_judged_with(root: &Path, path: &str, max: u64, m: &mut Mounts) -> std::io::Result<Vec<u8>> {
    let w = walk_asked_with(root, path, m).map_err(|e| {
        if absent(&e) {
            std::io::Error::from(std::io::ErrorKind::NotFound)
        } else {
            e
        }
    })?;
    let what = match w.cached.mode & libc::S_IFMT {
        libc::S_IFREG => None,
        libc::S_IFIFO => Some("a FIFO"),
        libc::S_IFSOCK => Some("a socket"),
        libc::S_IFCHR | libc::S_IFBLK => Some("a device"),
        _ => Some("not a regular file"),
    };
    if let Some(what) = what {
        return Err(std::io::Error::other(what));
    }
    let f = kernel_roots::reopen_fd(
        &w.file,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
    )?;
    let mut b = Vec::new();
    f.take(max + 1).read_to_end(&mut b)?;
    if b.len() as u64 > max {
        return Err(std::io::Error::other(format!("larger than {max} bytes")));
    }
    Ok(b)
}

/// The re-check of #582 (N3): the names a preload list holds, as the
/// loader splits it ([`preload_names_raw`]), each as text (a byte that is
/// not UTF-8 replaced: the judges that need the exact bytes use
/// [`preload_names_raw`]).
pub fn preload_names(text: &[u8]) -> Vec<String> {
    preload_names_raw(text)
        .iter()
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect()
}

/// Lot 2.7 (the review of #666): the names of a preload list byte for
/// byte as glibc's `rtld` splits them: `#` turns the rest of its line into
/// blanks; the names are separated by exactly `' '`, `'\t'`, `'\n'` and
/// `':'` (a form feed, a carriage return, a byte that is not UTF-8 is part
/// of a name); the list is read as a C string up to its first NUL, except
/// its last name when the list does not end with a separator — that one is
/// read on its own, up to its own first NUL.
pub fn preload_names_raw(text: &[u8]) -> Vec<Vec<u8>> {
    let mut f = text.to_vec();
    let mut i = 0;
    while i < f.len() {
        if f[i] == b'#' {
            while i < f.len() && f[i] != b'\n' {
                f[i] = b' ';
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    let sep = |b: &u8| matches!(*b, b' ' | b'\t' | b'\n' | b':');
    let cut = |s: &[u8]| s[..s.iter().position(|&b| b == 0).unwrap_or(s.len())].to_vec();
    let (main, last): (&[u8], Option<&[u8]>) = match f.last() {
        None => return Vec::new(),
        Some(b) if sep(b) => (&f[..f.len() - 1], None),
        Some(_) => {
            let p = f.iter().rposition(sep).map_or(0, |i| i + 1);
            (&f[..p.saturating_sub(1)], Some(&f[p..]))
        }
    };
    let mut out: Vec<Vec<u8>> = Vec::new();
    let main = cut(main);
    let names = main.split(sep).map(<[u8]>::to_vec).chain(last.map(cut));
    for n in names {
        if !n.is_empty() && !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// The directories the loader searches for a name without a `/` (the
/// default paths of the supported layouts: Debian's multiarch, Fedora's
/// `lib64`, merged `/usr` or not).
pub const SEARCH_DIRS: &[&str] = &[
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib64",
    "/usr/lib64",
    "/lib",
    "/usr/lib",
];

/// The re-check of #582 (N3): every path the loader may load for preload
/// entry `name` on this host ([`candidates_in`] below `/`).
pub fn candidates(name: &str) -> Vec<String> {
    candidates_in(Path::new("/"), name)
}

/// The re-check of #582 (N3): every path the loader may load for preload
/// entry `name` — the path itself, its `$LIB` and `$PLATFORM` expansions
/// (each a supported layout's), or, for a name without a `/`, `name` in
/// each of [`SEARCH_DIRS`]. Lot 2.7: and, for such a name, every path
/// the loader's cache below `root` maps it to ([`LD_CACHE`]: what
/// `ldconfig` made loadable, `/usr/local/lib` or a vendor's directory
/// included), then `name` in each directory `ldconfig`'s configuration
/// names ([`LD_CONF`], `ld.so.conf.d` followed): what the next `ldconfig`
/// — any package's install runs one — makes loadable. Each path absolute
/// as on the host (`root` is where they are read: `/`, or a test's tree).
pub fn candidates_in(root: &Path, name: &str) -> Vec<String> {
    match Mounts::read() {
        Ok(mut m) => candidates_with(root, name, &mut m).0,
        Err(_) => fixed_candidates(name),
    }
}

/// [`candidates_in`] with the mount table of the judgment, and what could
/// not be read (the cache, a configuration file or directory): the review
/// of #666 — a cache or a configuration the judge cannot read is no
/// "nothing there", it is what it could not judge.
fn candidates_with(root: &Path, name: &str, m: &mut Mounts) -> (Vec<String>, Vec<String>) {
    let mut out = fixed_candidates(name);
    let mut unread = Vec::new();
    if !name.contains('/') {
        match cache_with(root, m) {
            Ok(c) => out.extend(c.into_iter().filter(|(k, _)| k == name).map(|(_, v)| v)),
            Err(e) => unread.push(format!("{LD_CACHE}: {e}")),
        }
        let conf = conf_with(root, m);
        unread.extend(conf.unread);
        out.extend(conf.dirs.iter().flat_map(|d| searched_in(d, name)));
    }
    let mut seen = std::collections::BTreeSet::new();
    out.retain(|p| seen.insert(p.clone()));
    (out, unread)
}

/// Lot 2.7 (the review of #666): the `glibc-hwcaps` subdirectories glibc
/// (2.33 and later) searches in each directory before the directory
/// itself, the highest x86-64 level first.
pub const HWCAPS_SUBDIRS: &[&str] = &[
    "glibc-hwcaps/x86-64-v4",
    "glibc-hwcaps/x86-64-v3",
    "glibc-hwcaps/x86-64-v2",
];

/// The paths the loader tries for `name` in directory `dir`, in its order:
/// each [`HWCAPS_SUBDIRS`], then `dir` itself.
fn searched_in(dir: &str, name: &str) -> Vec<String> {
    let dir = dir.trim_end_matches('/');
    HWCAPS_SUBDIRS
        .iter()
        .map(|h| format!("{dir}/{h}/{name}"))
        .chain(std::iter::once(format!("{dir}/{name}")))
        .collect()
}

/// [`candidates_in`]'s paths that no file of the host decides: the name,
/// its expansions, or the default directories.
fn fixed_candidates(name: &str) -> Vec<String> {
    let mut out = vec![name.to_string()];
    for (token, values) in [
        (
            "$LIB",
            &[
                "lib",
                "lib64",
                "lib/x86_64-linux-gnu",
                "usr/lib",
                "usr/lib64",
            ][..],
        ),
        (
            "${LIB}",
            &[
                "lib",
                "lib64",
                "lib/x86_64-linux-gnu",
                "usr/lib",
                "usr/lib64",
            ][..],
        ),
        ("$PLATFORM", &["x86_64", "haswell", "xeon_phi"][..]),
        ("${PLATFORM}", &["x86_64", "haswell", "xeon_phi"][..]),
    ] {
        out = out
            .into_iter()
            .flat_map(|p| {
                if p.contains(token) {
                    values.iter().map(|v| p.replace(token, v)).collect()
                } else {
                    vec![p]
                }
            })
            .collect();
    }
    if !name.contains('/') {
        out = SEARCH_DIRS
            .iter()
            .flat_map(|d| searched_in(d, name))
            .collect();
    }
    out.dedup();
    out
}

/// Lot 2.7: the dynamic loader's cache — where a name without a `/`
/// is looked up before the default directories (`ldconfig` writes it from
/// [`LD_CONF`]).
pub const LD_CACHE: &str = "/etc/ld.so.cache";
/// Lot 2.7: `ldconfig`'s configuration — the directories the next
/// `ldconfig` puts in [`LD_CACHE`] (`include` lines followed:
/// `ld.so.conf.d`).
pub const LD_CONF: &str = "/etc/ld.so.conf";
/// The most of the cache read (a host's is tens of KiB).
pub const LD_CACHE_MAX: u64 = 16 << 20;
/// The most of one configuration file read.
pub const LD_CONF_MAX: u64 = 1 << 20;
/// The configuration files followed through `include`, at most, and how
/// deep an include may nest.
pub const CONF_FILES_MAX: usize = 256;
pub const CONF_DEPTH_MAX: usize = 4;

/// The cache's format since glibc 2.32 (alone, or after the old one).
const CACHE_MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
/// The old format's magic (`CACHEMAGIC`, without its NUL).
const OLD_CACHE_MAGIC: &[u8] = b"ld.so-1.7.0";
const CACHE_HEADER: usize = 48;
const CACHE_ENTRY: usize = 24;
/// An entry's flags the x86-64 loader accepts: an ELF library for glibc
/// (`FLAG_ELF_LIBC6`), 64-bit (`FLAG_X8664_LIB64`).
const FLAGS_X8664: u32 = 0x0303;

/// Lot 2.7: the `(name, path)` entries of a loader's cache that the
/// x86-64 loader accepts, in the cache's order (a name may map to several
/// paths: `glibc-hwcaps` subdirectories). The new format is read wherever
/// it starts (alone, or after the old format's entries); its strings are
/// offsets from its own header. `Err` when the bytes hold no cache of that
/// format, or one cut short.
pub fn cache_entries(b: &[u8]) -> Result<Vec<(String, String)>, String> {
    // the review of #666: where glibc's `_dl_load_cache_lookup` takes the
    // new header — at 0, or right after the old format's entries (16 bytes
    // of header, 12 per entry, aligned to 8) — never the first bytes that
    // look like one (a decoy in the old entries)
    let at = if b.starts_with(CACHE_MAGIC) {
        0
    } else if b.starts_with(OLD_CACHE_MAGIC) {
        let n = b
            .get(12..16)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
            .ok_or("cut short")?;
        let at = n
            .checked_mul(12)
            .and_then(|e| e.checked_add(16 + 7))
            .map(|e| e & !7)
            .ok_or("cut short")?;
        if b.get(at..at + CACHE_MAGIC.len()) != Some(CACHE_MAGIC) {
            return Err("an old-format cache with no entry of the format glibc reads".into());
        }
        at
    } else {
        return Err("no cache of the format glibc reads".into());
    };
    let h = &b[at..];
    let word = |o: usize| {
        h.get(o..o + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    // the header's flags byte: 3 is a big-endian cache
    if h.get(28) == Some(&3) {
        return Err("a big-endian cache".into());
    }
    let nlibs = word(20).ok_or("cut short")? as usize;
    if nlibs > h.len().saturating_sub(CACHE_HEADER) / CACHE_ENTRY {
        return Err("cut short".into());
    }
    let text = |o: u32| -> Option<String> {
        let rest = h.get(o as usize..)?;
        let end = rest.iter().position(|&c| c == 0)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    };
    let mut out = Vec::new();
    for i in 0..nlibs {
        let e = CACHE_HEADER + i * CACHE_ENTRY;
        let (Some(flags), Some(key), Some(value)) = (word(e), word(e + 4), word(e + 8)) else {
            return Err("cut short".into());
        };
        if flags != FLAGS_X8664 {
            continue;
        }
        if let (Some(k), Some(v)) = (text(key), text(value)) {
            out.push((k, v));
        }
    }
    Ok(out)
}

/// Lot 2.7: [`cache_entries`] of the cache below `root`: `Ok(empty)`
/// when there is none (the loader then searches the default directories
/// only), `Err` when it cannot be read as one — larger than
/// [`LD_CACHE_MAX`] (the loader maps it whole), on a file system not
/// asked, not a cache of the format glibc reads: what the loader takes from
/// it is then not known (the review of #666: never "no cache").
pub fn cache_in(root: &Path) -> Result<Vec<(String, String)>, String> {
    cache_with(root, &mut Mounts::read().map_err(|e| e.to_string())?)
}

fn cache_with(root: &Path, m: &mut Mounts) -> Result<Vec<(String, String)>, String> {
    match read_judged_with(root, LD_CACHE, LD_CACHE_MAX, m) {
        Ok(b) => cache_entries(&b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.to_string()),
    }
}

/// Lot 2.7: what `ldconfig`'s configuration names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Conf {
    /// The directories, in order (the next `ldconfig` puts their
    /// libraries in the cache).
    pub dirs: Vec<String>,
    /// The configuration files read (absolute host paths): the main one
    /// and every file an `include` named.
    pub files: Vec<String>,
    /// What could not be followed (a file not readable, includes past the
    /// bounds).
    pub unread: Vec<String>,
}

/// Lot 2.7: `ldconfig`'s configuration below `root`, as `ldconfig`
/// reads it: `#` starts a comment; `include` names glob patterns (a `*` or
/// `?` in the last component; relative to the including file's
/// directory); `hwcap` lines are obsolete and skipped; any other word is a
/// directory (an old `dir=type` suffix dropped). Bounded:
/// [`CONF_FILES_MAX`] files, [`CONF_DEPTH_MAX`] levels, each file
/// [`LD_CONF_MAX`] bytes, a regular file only (never a FIFO waited on).
pub fn conf_in(root: &Path) -> Conf {
    match Mounts::read() {
        Ok(mut m) => conf_with(root, &mut m),
        Err(e) => Conf {
            unread: vec![format!("this process's mount table was not read ({e})")],
            ..Conf::default()
        },
    }
}

fn conf_with(root: &Path, m: &mut Mounts) -> Conf {
    let mut c = Conf::default();
    conf_file(root, LD_CONF, 0, &mut c, m);
    c
}

fn conf_file(root: &Path, file: &str, depth: usize, c: &mut Conf, m: &mut Mounts) {
    // the review of #666: a `..` taken after the links before it, as the
    // kernel takes it (an include's `../ld.so.conf` is that file, read once)
    let file = &match dots_resolved(root, file, m) {
        Ok(f) => f,
        Err(e) if absent(&e) => return,
        Err(e) => {
            c.unread.push(format!("{file}: {e}"));
            return;
        }
    };
    if c.files.iter().any(|f| f == file) {
        return;
    }
    if c.files.len() >= CONF_FILES_MAX || depth > CONF_DEPTH_MAX {
        c.unread.push(format!("{file}: past the bounds followed"));
        return;
    }
    let text = match read_judged_with(root, file, LD_CONF_MAX, m) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            c.unread.push(format!("{file}: {e}"));
            return;
        }
    };
    c.files.push(file.to_string());
    let here = Path::new(file)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".into());
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut words = line.split(|ch: char| ch.is_ascii_whitespace());
        match words.next() {
            None | Some("") => {}
            Some("include") => {
                for pat in words.filter(|w| !w.is_empty()) {
                    let pat = if pat.starts_with('/') {
                        pat.to_string()
                    } else {
                        format!("{}/{pat}", here.trim_end_matches('/'))
                    };
                    for f in glob_last(root, &pat, &mut c.unread, m) {
                        conf_file(root, &f, depth + 1, c, m);
                    }
                }
            }
            Some(w) if w.eq_ignore_ascii_case("hwcap") => {}
            Some(first) => {
                for d in std::iter::once(first)
                    .chain(words)
                    .flat_map(|w| w.split([':', ',']))
                {
                    let d = d.split('=').next().unwrap_or("").trim_end_matches('/');
                    if d.starts_with('/') && !c.dirs.iter().any(|x| x == d) {
                        c.dirs.push(d.to_string());
                    }
                }
            }
        }
    }
}

/// The most names of one directory read by a judge (far above any
/// `ld.so.conf.d` or drop-in directory).
pub const DIR_NAMES_MAX: usize = 1 << 16;

/// The files below `root` a pattern names whose wildcards (`*`, `?`) are
/// in its last component, sorted (as `glob(3)` returns them); a pattern
/// without one names itself. The review of #666: the directory is
/// listed through the judged walk ([`list_walked`]) — one on a file system
/// not asked (a FUSE daemon that never answers, an automount) is never
/// listed: it goes to `unread`, as a directory that cannot be listed, a
/// matching name that is not UTF-8 and matches past [`CONF_FILES_MAX`].
fn glob_last(root: &Path, pat: &str, unread: &mut Vec<String>, m: &mut Mounts) -> Vec<String> {
    let (dir, last) = pat.rsplit_once('/').unwrap_or(("", pat));
    if !last.contains(['*', '?']) {
        return vec![pat.to_string()];
    }
    let listed = if dir.is_empty() { "/" } else { dir };
    let names = match list_walked_with(root, listed, DIR_NAMES_MAX, m) {
        Ok((_, n)) => n,
        Err(e) if absent(&e) => return Vec::new(),
        Err(e) => {
            unread.push(format!("{listed}: {e}"));
            return Vec::new();
        }
    };
    if names.len() >= DIR_NAMES_MAX {
        unread.push(format!("{listed}: more than {DIR_NAMES_MAX} names"));
    }
    let mut out: Vec<String> = Vec::new();
    for n in names {
        let b = n.as_encoded_bytes();
        if b.starts_with(b".") || !wild_match(last.as_bytes(), b) {
            continue;
        }
        match n.into_string() {
            Ok(n) => out.push(format!("{dir}/{n}")),
            Err(n) => unread.push(format!("{dir}/{}: a name that is not UTF-8", n.display())),
        }
    }
    out.sort();
    if out.len() > CONF_FILES_MAX {
        unread.push(format!("{pat}: more than {CONF_FILES_MAX} files"));
        out.truncate(CONF_FILES_MAX);
    }
    out
}

/// `name` matches `pat` (`*` any run, `?` one byte, anything else itself):
/// one pass with the last star's backtrack, linear in both (a pattern of
/// many stars costs no more).
fn wild_match(pat: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pat.len() && (pat[p] == b'?' || pat[p] == name[n]) && pat[p] != b'*' {
            p += 1;
            n += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star = Some((p, n));
            p += 1;
        } else if let Some((sp, sn)) = star {
            p = sp + 1;
            n = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    pat[p..].iter().all(|&c| c == b'*')
}

/// What a preload list makes every dynamically linked start load (lot 377).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// No list.
    Absent,
    /// A list that loads nothing: `names` names (0: empty, or comments
    /// only), none of a file that exists.
    Inert { names: usize },
    /// The files that exist at the paths its names resolve to (each
    /// absolute, as the daemons' start resolves it from `/`).
    Loads(Vec<String>),
    /// Lot 385 (the review of #593): no file this caller saw, and a path a
    /// name resolves to whose `stat(2)` failed for another reason than its
    /// absence — `EACCES` in a directory this user cannot search
    /// (`nn-admin host-check` without root): what the list loads is not
    /// known to this caller. Each such path, with its error's kind.
    Unseen(Vec<(String, std::io::ErrorKind)>),
    /// A list that cannot be read as one (a FIFO, a device, too large, a
    /// read error): every start reads it, and nothing says what it loads.
    Unjudged(String),
}

/// [`Verdict`] of the list at `list` (an absolute path), its names
/// resolved below `root` (`/` on a host; a test's tree). A name's
/// candidate exists when the walk to it ends at a file (symbolic links
/// followed) — present, whether or not the loader would accept the file;
/// it is absent only when the path walk ends at no entry (`ENOENT`) or at a
/// file where a directory should be (`ENOTDIR`), which ends it the same way
/// for every caller. Any other failure (`EACCES`: a directory this user
/// cannot search) is no absence: [`Verdict::Unseen`] unless a file was
/// found. Lot 2.7 (the re-check of #582): every path is
/// walked one name at a time and nothing is asked of a file system that may
/// never answer ([`walk_asked`]: a FUSE daemon, a network or automounted
/// one): a name reaching one is not judged ([`Verdict::Unjudged`]) unless
/// a file was found — the judge is never blocked.
pub fn judge_in(root: &Path, list: &Path) -> Verdict {
    match Mounts::read() {
        Ok(mut m) => judge_in_with(root, list, &mut m),
        Err(e) => Verdict::Unjudged(format!(
            "this process's mount table was not read ({e}): nothing judged"
        )),
    }
}

fn judge_in_with(root: &Path, list: &Path, mounts: &mut Mounts) -> Verdict {
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    let text = match read_list(&at(&list.to_string_lossy())) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Verdict::Absent,
        Err(e) => return Verdict::Unjudged(e.to_string()),
    };
    let names = preload_names_raw(&text);
    let mut found: Vec<String> = Vec::new();
    let mut unseen: Vec<(String, std::io::ErrorKind)> = Vec::new();
    let mut not_asked: Vec<String> = Vec::new();
    for n in &names {
        // the review of #666: what the loader takes from a name the
        // judge cannot resolve to one path is not judged, never inert
        let Ok(n) = std::str::from_utf8(n) else {
            not_asked.push(format!(
                "{}: a name that is not UTF-8",
                String::from_utf8_lossy(n)
            ));
            continue;
        };
        if n.contains("$ORIGIN") || n.contains("${ORIGIN}") {
            not_asked.push(format!(
                "{n}: $ORIGIN is the directory of each program that starts"
            ));
            continue;
        }
        let (cands, unread) = candidates_with(root, n, mounts);
        for u in unread {
            if !not_asked.contains(&u) {
                not_asked.push(u);
            }
        }
        for c in cands {
            let c = if c.starts_with('/') {
                c
            } else {
                format!("/{c}")
            };
            if found.contains(&c) || unseen.iter().any(|(u, _)| *u == c) || not_asked.contains(&c) {
                continue;
            }
            match walk_asked_with(root, &c, mounts) {
                Ok(_) => found.push(c),
                Err(e) if absent(&e) => {}
                Err(e) if refused(&e) => not_asked.push(c),
                Err(e) => unseen.push((c, e.kind())),
            }
        }
    }
    if !found.is_empty() {
        Verdict::Loads(found)
    } else if !not_asked.is_empty() {
        Verdict::Unjudged(format!(
            "{}: not judged (a file system that is not asked — FUSE, network, automount — \
             or what the loader reads that could not be read)",
            not_asked.join(", ")
        ))
    } else if !unseen.is_empty() {
        Verdict::Unseen(unseen)
    } else {
        Verdict::Inert { names: names.len() }
    }
}

/// The walk ended at no entry, or at a file where a directory should be.
fn absent(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR))
        || matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        )
}

/// The walk stopped at a file system it does not ask ([`walk_asked`]):
/// its own refusal, no error of the kernel's.
fn refused(e: &std::io::Error) -> bool {
    e.raw_os_error().is_none() && e.kind() == std::io::ErrorKind::PermissionDenied
}

/// Lot 2.7: the file systems never asked about a file by the
/// loader's judges: served by a daemon in user space (FUSE, and its block
/// form), over the network, or mounted on demand (autofs) — one that does
/// not answer would block the judge for good.
pub fn not_asked(fstype: &str) -> bool {
    fstype == "fuse"
        || fstype == "fuseblk"
        || fstype.starts_with("fuse.")
        || matches!(
            fstype,
            "nfs"
                | "nfs4"
                | "cifs"
                | "smb3"
                | "smbfs"
                | "9p"
                | "ceph"
                | "glusterfs"
                | "afs"
                | "autofs"
        )
}

/// This process's mounts: the ids its table shows, those of a file system
/// [`not_asked`].
#[derive(Debug, Default)]
pub struct Mounts {
    known: Vec<u64>,
    refused: Vec<u64>,
    reread: bool,
}

impl Mounts {
    /// The table of `mountinfo`'s text (`/proc/<pid>/mountinfo`).
    pub fn of(mountinfo: &str) -> Mounts {
        let mut m = Mounts::default();
        for line in mountinfo.lines() {
            let Some(id) = line.split(' ').next().and_then(|i| i.parse().ok()) else {
                continue;
            };
            let fstype = line
                .split_once(" - ")
                .and_then(|(_, r)| r.split(' ').next())
                .unwrap_or("");
            m.known.push(id);
            if not_asked(fstype) {
                m.refused.push(id);
            }
        }
        m
    }

    /// The table of `mountinfo`'s text, never read again for a mount it
    /// does not show (that one stays refused): a pass that judges by one
    /// table it was given (a test's).
    pub fn fixed(mountinfo: &str) -> Mounts {
        Mounts {
            reread: true,
            ..Mounts::of(mountinfo)
        }
    }

    /// This process's table now (procfs: never blocks), read beneath the
    /// anchored `/proc` ([`kernel_roots::read`]) as bytes.
    pub fn read() -> std::io::Result<Mounts> {
        let b = kernel_roots::read("/proc/self/mountinfo", PROC_TABLE_MAX)?;
        Ok(Mounts::of(&String::from_utf8_lossy(&b)))
    }

    /// A file reached through mount `id` may be asked: its table shows it
    /// (read again once for a mount newer than the table) and not as one
    /// [`not_asked`].
    pub fn asked(&mut self, id: u64) -> bool {
        if !self.known.contains(&id) && !self.reread {
            self.reread = true;
            // a table not read again keeps the one read: that mount stays
            // unknown, and refused
            if let Ok(m) = Mounts::read() {
                *self = Mounts { reread: true, ..m };
            }
        }
        self.known.contains(&id) && !self.refused.contains(&id)
    }
}

/// Lot 2.7 (the re-check of #582): `path` (absolute, as on
/// the host) walked below `root` one name at a time, symbolic links
/// followed, each directory judged before a name is looked up in it and
/// nothing asked of a file system [`not_asked`]
/// ([`kernel_roots::walk_judged`]): a FUSE daemon that never answers, an
/// NFS hard mount, cannot block the judge. Its `.` and `..` are resolved by
/// their text first (the walk takes neither). `PermissionDenied` with no
/// OS error: refused there, not judged.
pub fn walk_asked(root: &Path, path: &str) -> std::io::Result<kernel_roots::Walked> {
    walk_asked_with(root, path, &mut Mounts::read()?)
}

/// The most of a process's own table read (its maps, its mounts).
const PROC_TABLE_MAX: u64 = 16 << 20;

fn walk_asked_with(
    root: &Path,
    path: &str,
    mounts: &mut Mounts,
) -> std::io::Result<kernel_roots::Walked> {
    let path = dots_resolved(root, path, mounts)?;
    walk_plain(root, &path, mounts)
}

/// [`walk_asked_with`] of a path with no `..`.
fn walk_plain(
    root: &Path,
    path: &str,
    mounts: &mut Mounts,
) -> std::io::Result<kernel_roots::Walked> {
    let r = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(root)?;
    kernel_roots::walk_judged(
        &r,
        root,
        Path::new(path.trim_start_matches('/')),
        true,
        &mut |c: &Cached| mounts.asked(c.mnt_id),
    )
}

/// The review of #666: `path` (absolute, as on the host) with each
/// `..` taken where the kernel and the loader take it — after the
/// symbolic links before it: the directory walked to so far (links
/// followed, judged) is where its parent is taken, never its text
/// (`/lib/../x.so` with `/lib -> usr/lib` is `/usr/x.so`). `.` and empty
/// names dropped.
fn dots_resolved(root: &Path, path: &str, mounts: &mut Mounts) -> std::io::Result<String> {
    // the directory reached so far, as on the host ("" is `/`)
    let mut done = String::new();
    let mut pending: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                if !pending.is_empty() {
                    let at = format!("{done}/{}", pending.join("/"));
                    pending.clear();
                    let w = walk_plain(root, &at, mounts)?;
                    if w.cached.mode & libc::S_IFMT != libc::S_IFDIR {
                        return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
                    }
                    done = host_path(root, &w.path)?;
                }
                done.truncate(done.rfind('/').unwrap_or(0));
            }
            c => pending.push(c),
        }
    }
    Ok(if pending.is_empty() && done.is_empty() {
        "/".into()
    } else {
        format!("{done}/{}", pending.join("/"))
            .trim_end_matches('/')
            .to_string()
    })
}

/// The path a walk below `root` reached (`walked`: `root` joined with
/// what it walked), as on the host ("" for `/`); `Err` for a walk an
/// absolute link took out of a test's tree.
fn host_path(root: &Path, walked: &Path) -> std::io::Result<String> {
    let rel = walked
        .strip_prefix(root)
        .map_err(|_| std::io::Error::other("a link leads out of the judged tree"))?;
    let rel = rel.to_string_lossy();
    Ok(if rel.is_empty() {
        String::new()
    } else {
        format!("/{}", rel.trim_end_matches('/'))
    })
}

/// Lot 2.7 (the review of #666): the names in directory `dir`
/// below `root` (at most `max`, not `.` and `..`), the directory reached by
/// [`walk_asked`] and listed through the walked descriptor — a directory on
/// a file system not asked is never listed (`PermissionDenied`, no OS
/// error) — and where the walk found it (as on the host).
pub fn list_walked(
    root: &Path,
    dir: &str,
    max: usize,
) -> std::io::Result<(String, Vec<std::ffi::OsString>)> {
    list_walked_with(root, dir, max, &mut Mounts::read()?)
}

/// [`list_walked`] with the mount table of the caller's pass.
pub fn list_walked_with(
    root: &Path,
    dir: &str,
    max: usize,
    m: &mut Mounts,
) -> std::io::Result<(String, Vec<std::ffi::OsString>)> {
    let w = walk_asked_with(root, dir, m)?;
    if w.cached.mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
    }
    let at = host_path(root, &w.path).unwrap_or_else(|_| dir.to_string());
    let f = kernel_roots::reopen_fd(
        &w.file,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )?;
    Ok((at, kernel_roots::dir_names_max(f, max)?))
}

/// Lot 2.7 (the review of #666): what is at `path` below `root`,
/// reached by [`walk_asked`] (symbolic links followed): `Ok(None)` when the
/// walk ends at no entry; its error when it could not be walked (a file
/// system not asked: `PermissionDenied` with no OS error).
pub fn found_walked(root: &Path, path: &str) -> std::io::Result<Option<kernel_roots::Walked>> {
    match walk_asked(root, path) {
        Ok(w) => Ok(Some(w)),
        Err(e) if absent(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Lot 2.7 (the review of #666): whether `path` below `root` is a
/// symbolic link itself (its last name not followed), its directory
/// reached by [`walk_asked`].
pub fn is_link_walked(root: &Path, path: &str) -> std::io::Result<bool> {
    let mut m = Mounts::read()?;
    let path = dots_resolved(root, path, &mut m)?;
    let Some((dir, name)) = path.rsplit_once('/').filter(|(_, n)| !n.is_empty()) else {
        return Ok(false);
    };
    let d = match walk_plain(root, if dir.is_empty() { "/" } else { dir }, &mut m) {
        Ok(d) => d,
        Err(e) if absent(&e) => return Ok(false),
        Err(e) => return Err(e),
    };
    match kernel_roots::walk_judged(
        &d.file,
        &d.path,
        Path::new(name),
        false,
        &mut |c: &Cached| m.asked(c.mnt_id),
    ) {
        Ok(_) => Ok(false),
        Err(e) if absent(&e) => Ok(false),
        // the walk's own refusal of the link it may not follow
        Err(e) if e.raw_os_error().is_none() && e.kind() == std::io::ErrorKind::InvalidInput => {
            Ok(true)
        }
        Err(e) => Err(e),
    }
}

/// Lot 2.7 (the re-check of #666): an entry of a directory as `lstat`
/// sees it, reached by [`entry_walked`].
#[derive(Debug)]
pub struct Entry {
    /// The entry itself, `O_PATH` (a symbolic link is the link).
    pub file: std::fs::File,
    /// Its metadata (`lstat`'s), read through [`Self::file`].
    pub meta: std::fs::Metadata,
}

/// Lot 2.7 (the re-check of #666): the entry `name` of directory `dir`
/// below `root` as `lstat` sees it, nothing asked of a file system
/// [`not_asked`]: the directory reached by [`walk_asked`] (symbolic links
/// followed, judged), then every name of the path that walk found opened
/// one at a time `O_PATH | O_NOFOLLOW` ([`kernel_roots::walk_root`]) and
/// judged before the next is looked up in it — `name` too: a symbolic link
/// is the link itself, a FUSE mounted over the entry is never asked
/// (`PermissionDenied`, no OS error). Its metadata is read through the
/// descriptor reached. `name` is one component (else `EINVAL`), its bytes
/// as they are (a name that is not UTF-8 too).
pub fn entry_walked(root: &Path, dir: &str, name: &std::ffi::OsStr) -> std::io::Result<Entry> {
    entry_walked_with(root, dir, name, &mut Mounts::read()?)
}

/// [`entry_walked`] with the mount table of the caller's pass.
pub fn entry_walked_with(
    root: &Path,
    dir: &str,
    name: &std::ffi::OsStr,
    m: &mut Mounts,
) -> std::io::Result<Entry> {
    // (a directory that is not one: the first step below it is `ENOTDIR`)
    let d = walk_asked_with(root, dir, m)?;
    let (mut at, names) = kernel_roots::walk_root(&d.path)?;
    step_asked(&at, m)?;
    for n in names
        .iter()
        .map(std::ffi::OsString::as_os_str)
        .chain([name])
    {
        at = at.step(n)?;
        step_asked(&at, m)?;
    }
    let file = at.file().try_clone()?;
    let meta = file.metadata()?;
    Ok(Entry { file, meta })
}

/// One step of [`entry_walked_with`] judged: the file it reached is on a
/// file system that may be asked ([`Mounts::asked`]), told by the kernel's
/// cache ([`kernel_roots::cached`]: nothing asked of it).
fn step_asked(at: &kernel_roots::WalkDir, m: &mut Mounts) -> std::io::Result<()> {
    let c = kernel_roots::cached(at.file())?;
    if m.asked(c.mnt_id) {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!(
            "on a file system the agent does not ask (device {}:{}, mount {}): not verified",
            c.dev >> 20,
            c.dev & 0xfffff,
            c.mnt_id
        ),
    ))
}

/// Lot 2.7 (the re-check of #666): the regular file an [`entry_walked`]
/// reached, read through its descriptor — the inode its metadata was read
/// from, no name looked up again — at most `max` bytes (more is an error);
/// anything but a regular file is never opened for reading.
pub fn read_entry(e: &Entry, max: u64) -> std::io::Result<Vec<u8>> {
    if e.meta.mode() & libc::S_IFMT != libc::S_IFREG {
        return Err(std::io::Error::other("not a regular file"));
    }
    let f = kernel_roots::reopen_fd(
        &e.file,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
    )?;
    let mut b = Vec::new();
    f.take(max + 1).read_to_end(&mut b)?;
    if b.len() as u64 > max {
        return Err(std::io::Error::other(format!("larger than {max} bytes")));
    }
    Ok(b)
}

/// Lot 2.7 (the re-check of #666): where `path` below `root` leads — its
/// symbolic links followed as the kernel follows them, judged
/// ([`walk_asked`]) — as on the host.
pub fn resolved_walked(root: &Path, path: &str, m: &mut Mounts) -> std::io::Result<String> {
    let w = walk_asked_with(root, path, m)?;
    let at = host_path(root, &w.path)?;
    Ok(if at.is_empty() { "/".into() } else { at })
}

/// The walk ended at no entry, or at a file where a directory should be
/// ([`walk_asked`], [`list_walked`], [`entry_walked`]): nothing there.
pub fn walked_absent(e: &std::io::Error) -> bool {
    absent(e)
}

/// What [`config_walked`]'s [`crate::config_read::Config::Unjudgeable`]
/// starts with for a file on a file system not asked.
pub const NOT_ASKED: &str = "on a file system the judge does not ask (FUSE, network, automount)";

/// Lot 2.7 (the review of #666): a configuration file systemd reads
/// (a drop-in, `system.conf`, an `EnvironmentFile=`) read as
/// [`crate::config_read::read_config`] reads it — bytes, bounded, a regular
/// file only, `/dev/null` empty — but reached by [`walk_asked`]: one on a
/// file system not asked (a FUSE daemon that never answers) is never asked,
/// it is [`crate::config_read::Config::Unjudgeable`].
pub fn config_walked(path: &Path) -> crate::config_read::Config {
    match Mounts::read() {
        Ok(mut m) => config_walked_with(path, &mut m),
        Err(e) => crate::config_read::Config::Unjudgeable(format!(
            "it could not be read (the mount table: {e}): what systemd reads there cannot be judged"
        )),
    }
}

/// [`config_walked`] with the mount table of the caller's pass.
pub fn config_walked_with(path: &Path, m: &mut Mounts) -> crate::config_read::Config {
    use crate::config_read::{Config, MAX_CONFIG_BYTES};
    let Some(p) = path.to_str() else {
        return Config::Unjudgeable(
            "a path that is not UTF-8: what systemd reads there cannot be judged".into(),
        );
    };
    let unjudgeable = |e: std::io::Error| {
        Config::Unjudgeable(format!(
            "it could not be read ({e}): what systemd reads there cannot be judged"
        ))
    };
    let w = match walk_asked_with(Path::new("/"), p, m) {
        Ok(w) => w,
        Err(e)
            if absent(&e)
                || matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENAMETOOLONG))
                || (e.raw_os_error().is_none() && e.kind() == std::io::ErrorKind::InvalidInput) =>
        {
            return Config::Absent;
        }
        Err(e) if refused(&e) => return Config::Unjudgeable(format!("{NOT_ASKED} ({e})")),
        Err(e) => return unjudgeable(e),
    };
    match w.cached.mode & libc::S_IFMT {
        libc::S_IFREG => {}
        libc::S_IFCHR
            if w.file
                .metadata()
                .is_ok_and(|m| m.rdev() == libc::makedev(1, 3)) =>
        {
            return Config::Text(String::new());
        }
        kind => {
            let what = match kind {
                libc::S_IFIFO => "a FIFO",
                libc::S_IFSOCK => "a socket",
                libc::S_IFCHR => "a character device",
                libc::S_IFBLK => "a block device",
                libc::S_IFDIR => "a directory",
                _ => "not a regular file",
            };
            return Config::Unjudgeable(format!(
                "{what}, not a regular file: what systemd reads from it cannot be judged"
            ));
        }
    }
    let f = match kernel_roots::reopen_fd(
        &w.file,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
    ) {
        Ok(f) => f,
        Err(e) => return unjudgeable(e),
    };
    let mut bytes = Vec::new();
    if let Err(e) = f.take(MAX_CONFIG_BYTES).read_to_end(&mut bytes) {
        return unjudgeable(e);
    }
    Config::Text(String::from_utf8_lossy(&bytes).into_owned())
}

/// Lot 2.7: a file's identity as the loader would find it, without
/// reading it: device, inode, length and its times (a write in place moves
/// `ctime`; a file renamed over it is another inode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileId {
    /// No file there.
    Missing,
    File {
        dev: u64,
        ino: u64,
        len: u64,
        mtime_ns: i128,
        ctime_ns: i128,
    },
    /// Something there that is no regular file, or a `stat(2)` that failed
    /// for another reason than an absence: in words.
    Unjudged(String),
}

/// [`FileId`] of `path` below `root` (symbolic links followed, as the
/// loader opens it), reached by [`walk_asked`]: a file system that may not
/// answer is not asked (`Unjudged`).
pub fn file_id(root: &Path, path: &str) -> FileId {
    match Mounts::read() {
        Ok(mut m) => located(root, path, &mut m).0,
        Err(e) => FileId::Unjudged(e.to_string()),
    }
}

/// [`file_id`] with the judgment's mount table, and where the walk found
/// the file (links followed, `..` taken after them; as on the host).
fn located(root: &Path, path: &str, m: &mut Mounts) -> (FileId, Option<String>) {
    let w = match walk_asked_with(root, path, m) {
        Ok(w) => w,
        Err(e) if absent(&e) => return (FileId::Missing, None),
        Err(e) => return (FileId::Unjudged(format!("{path}: {e}")), None),
    };
    let at = host_path(root, &w.path).ok();
    if w.cached.mode & libc::S_IFMT != libc::S_IFREG {
        return (FileId::Unjudged(format!("{path}: not a regular file")), at);
    }
    let id = match w.file.metadata() {
        Ok(m) => FileId::File {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mtime_ns: i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()),
            ctime_ns: i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec()),
        },
        Err(e) => FileId::Unjudged(format!("{path}: {e}")),
    };
    (id, at)
}

/// The last change of what is at `path` below `root` (a file's or a
/// directory's mtime, links followed), reached by the judged walk; `None`
/// when nothing is there or it cannot be walked.
fn mtime_walked(root: &Path, path: &str, m: &mut Mounts) -> Option<i128> {
    let w = walk_asked_with(root, path, m).ok()?;
    let md = w.file.metadata().ok()?;
    Some(i128::from(md.mtime()) * 1_000_000_000 + i128::from(md.mtime_nsec()))
}

/// The release's program interpreter (`PT_INTERP`): opened by the kernel
/// by this path, never looked up.
pub const INTERP: &str = "/lib64/ld-linux-x86-64.so.2";

/// The package managers' databases: a library replaced while one of them
/// changed is a package's upgrade, most likely; replaced while none did,
/// it is not.
pub const PACKAGE_DBS: &[&str] = &[
    "/var/lib/dpkg/status",
    "/var/lib/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages",
];

/// Lot 2.7 (the review of #666): what a package transaction writes,
/// besides [`PACKAGE_DBS`], before or while it replaces files — dpkg's
/// journal directory (a record per package's step, folded into `status`
/// later), rpm's sqlite journal, dnf's history (written as a transaction
/// starts): their last write tells when the last transaction ran.
pub const PACKAGE_JOURNALS: &[&str] = &[
    "/var/lib/dpkg/updates",
    "/var/lib/rpm/rpmdb.sqlite-wal",
    "/var/lib/dnf/history.sqlite",
    "/var/lib/dnf/history.sqlite-wal",
];

/// Lot 2.7 (the review of #666): a file a package transaction
/// replaced is changed before the transaction's last write to its
/// database; this much later still counts (a clock's step).
pub const TRANSACTION_SLACK_NS: i128 = 5_000_000_000;
/// … and while a transaction wrote this recently, a replaced file is not
/// judged yet (the transaction may not have written its record of it).
pub const TRANSACTION_SETTLE_NS: i128 = 120_000_000_000;

/// Lot 2.7: what the dynamic loader gives a start of our binaries
/// before their `main`, read without reading a library's contents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoaderInputs {
    /// The cache, and every configuration file `ldconfig` reads.
    pub config: BTreeMap<String, FileId>,
    /// Each library the release links (`start_check::EXPECTED_LIBS`, the
    /// interpreter apart): the paths it resolves to, in the cache's order
    /// (the loader opens the first it can) — the cache's for its name, else
    /// the default directories' that hold it.
    pub resolved: BTreeMap<String, Vec<String>>,
    /// Each path of [`Self::resolved`], and [`INTERP`]: its identity.
    pub libs: BTreeMap<String, FileId>,
    /// The directories `ldconfig`'s configuration names.
    pub conf_dirs: Vec<String>,
    /// [`PACKAGE_DBS`]: their identity.
    pub package_dbs: BTreeMap<String, FileId>,
    /// What could not be read: the cache, a configuration file.
    pub unread: Vec<String>,
    /// The review of #666: the libraries of [`Self::resolved`]
    /// with no entry in the cache — resolved by the default directories'
    /// search, in its order (each directory's `glibc-hwcaps` first).
    pub searched: std::collections::BTreeSet<String>,
}

/// Lot 2.7: [`LoaderInputs`] below `root` (`/`, or a test's tree).
pub fn loader_inputs_in(root: &Path) -> LoaderInputs {
    match Mounts::read() {
        Ok(mut m) => loader_inputs_with(root, &mut m),
        Err(e) => LoaderInputs {
            unread: vec![format!("this process's mount table was not read ({e})")],
            ..LoaderInputs::default()
        },
    }
}

fn loader_inputs_with(root: &Path, m: &mut Mounts) -> LoaderInputs {
    let mut li = LoaderInputs::default();
    let cache = cache_with(root, m).unwrap_or_else(|e| {
        li.unread.push(format!("{LD_CACHE}: {e}"));
        Vec::new()
    });
    li.config
        .insert(LD_CACHE.into(), located(root, LD_CACHE, m).0);
    let conf = conf_with(root, m);
    li.config
        .insert(LD_CONF.into(), located(root, LD_CONF, m).0);
    for f in &conf.files {
        li.config.insert(f.clone(), located(root, f, m).0);
    }
    li.unread.extend(conf.unread);
    li.conf_dirs = conf.dirs;
    for name in crate::start_check::EXPECTED_LIBS {
        if INTERP.ends_with(&format!("/{name}")) {
            continue;
        }
        let mut paths: Vec<String> = cache
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .collect();
        if paths.is_empty() {
            li.searched.insert((*name).to_string());
            paths = SEARCH_DIRS
                .iter()
                .flat_map(|d| searched_in(d, name))
                .filter(|p| located(root, p, m).0 != FileId::Missing)
                .collect();
        }
        let mut seen = std::collections::BTreeSet::new();
        paths.retain(|p| seen.insert(p.clone()));
        for p in &paths {
            li.libs.insert(p.clone(), located(root, p, m).0);
        }
        li.resolved.insert((*name).to_string(), paths);
    }
    li.libs.insert(INTERP.into(), located(root, INTERP, m).0);
    for db in PACKAGE_DBS {
        li.package_dbs
            .insert((*db).to_string(), located(root, db, m).0);
    }
    li
}

/// Lot 2.7: one difference between two readings of [`LoaderInputs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoaderChange {
    /// A library the release links resolves to other files: the next start
    /// of our binaries (of every program) loads another file by that name.
    Resolves {
        lib: String,
        before: Vec<String>,
        now: Vec<String>,
    },
    /// A directory `ldconfig`'s configuration names now, and did not, that
    /// holds a file of a release library's name: the next `ldconfig` may
    /// make that name resolve there.
    NewDir { dir: String, libs: Vec<String> },
    /// A file a release library resolves to (or the interpreter) replaced
    /// at its path; `packaged`: a package database changed meanwhile.
    Replaced { path: String, packaged: bool },
    /// The cache or a configuration file changed, appeared or went.
    Config { path: String },
    /// The review of #666: what the next start loads could not be judged
    /// — the cache or a configuration the loader reads could not be read,
    /// or is on a file system not asked: in words.
    Unjudged { what: String },
}

impl LoaderChange {
    /// What changes the code our next start runs with no package's
    /// transaction to account for it: kept as a degradation while it holds
    /// (a record only — it never stops a start).
    pub fn degrades(&self) -> bool {
        match self {
            LoaderChange::Resolves { .. } | LoaderChange::NewDir { .. } => true,
            LoaderChange::Replaced { packaged, .. } => !packaged,
            LoaderChange::Config { .. } => false,
            LoaderChange::Unjudged { .. } => true,
        }
    }

    /// The review of #666: this difference as it reads when no
    /// package transaction accounts for it — what a line raised for it
    /// says, whether a package database was written since or not.
    pub fn unexcused(&self) -> LoaderChange {
        match self {
            LoaderChange::Replaced { path, .. } => LoaderChange::Replaced {
                path: path.clone(),
                packaged: false,
            },
            other => other.clone(),
        }
    }

    /// One line for the journal and the signed record: names and paths,
    /// never a file's contents.
    pub fn detail(&self) -> String {
        match self {
            LoaderChange::Resolves { lib, before, now } => format!(
                "the loader now resolves {lib} to [{}], not to the file our running binary \
                 maps ([{}]): the next start of our binaries, and of every program, loads \
                 another file by that name",
                now.join(", "),
                before.join(", ")
            ),
            LoaderChange::NewDir { dir, libs } => format!(
                "ldconfig's configuration now names {dir}, which holds {}: the next ldconfig \
                 (any package's install runs one) may make the release's libraries load from it",
                libs.join(", ")
            ),
            LoaderChange::Replaced {
                path,
                packaged: false,
            } => format!(
                "{path}, a library our binaries load, was replaced at its path with no package \
                 database changed since the start: the next start loads another file there"
            ),
            LoaderChange::Replaced {
                path,
                packaged: true,
            } => format!(
                "{path}, a library our binaries load, was replaced at its path while a package \
                 database changed (an upgrade, most likely)"
            ),
            LoaderChange::Config { path } => {
                format!("the loader's configuration changed: {path}")
            }
            LoaderChange::Unjudged { what } => format!(
                "what the next start of our binaries loads could not be judged \
                 (unverifiable): {what}"
            ),
        }
    }
}

/// Lot 2.7: what differs from `before` in `now`, with `root` where a
/// new directory is looked into (`/`, or a test's tree).
pub fn loader_changes_in(
    root: &Path,
    before: &LoaderInputs,
    now: &LoaderInputs,
) -> Vec<LoaderChange> {
    let mut out = Vec::new();
    for (lib, paths) in &now.resolved {
        let was = before.resolved.get(lib).cloned().unwrap_or_default();
        if *paths != was {
            out.push(LoaderChange::Resolves {
                lib: lib.clone(),
                before: was,
                now: paths.clone(),
            });
        }
    }
    for dir in now
        .conf_dirs
        .iter()
        .filter(|d| !before.conf_dirs.contains(d))
    {
        let libs: Vec<String> = crate::start_check::EXPECTED_LIBS
            .iter()
            .filter(|n| {
                file_id(root, &format!("{}/{n}", dir.trim_end_matches('/'))) != FileId::Missing
            })
            .map(|n| n.to_string())
            .collect();
        if !libs.is_empty() {
            out.push(LoaderChange::NewDir {
                dir: dir.clone(),
                libs,
            });
        }
    }
    let packaged = now.package_dbs != before.package_dbs;
    for (path, id) in &now.libs {
        if let Some(was) = before.libs.get(path) {
            if was != id && was != &FileId::Missing {
                out.push(LoaderChange::Replaced {
                    path: path.clone(),
                    packaged,
                });
            }
        }
    }
    let keys: std::collections::BTreeSet<&String> =
        before.config.keys().chain(now.config.keys()).collect();
    for k in keys {
        if before.config.get(k) != now.config.get(k) {
            out.push(LoaderChange::Config { path: k.clone() });
        }
    }
    out
}

/// Lot 2.7: an executable file mapping of a process, by the kernel's
/// record (`/proc/<pid>/maps`): the file's path (without " (deleted)"),
/// whether it was unlinked since, its device (userspace encoding, as
/// `stat(2)` gives it) and inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub path: String,
    pub deleted: bool,
    pub dev: u64,
    pub ino: u64,
}

/// Lot 2.7: the executable file mappings `maps` shows, each file once.
pub fn executable_mappings(maps: &str) -> Vec<Mapping> {
    let mut out: Vec<Mapping> = Vec::new();
    for line in maps.lines() {
        let mut f = line.splitn(6, ' ');
        let (Some(_), Some(perms), Some(_), Some(dev), Some(ino)) =
            (f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let path = f.next().unwrap_or("").trim_start();
        let Ok(ino) = ino.parse::<u64>() else {
            continue;
        };
        if !perms.contains('x') || ino == 0 || !path.starts_with('/') {
            continue;
        }
        let Some((maj, min)) = dev.split_once(':') else {
            continue;
        };
        let (Ok(maj), Ok(min)) = (u32::from_str_radix(maj, 16), u32::from_str_radix(min, 16))
        else {
            continue;
        };
        let dev = libc::makedev(maj, min);
        if out.iter().any(|m| m.dev == dev && m.ino == ino) {
            continue;
        }
        let (path, deleted) = match path.strip_suffix(" (deleted)") {
            Some(p) => (p, true),
            None => (path, false),
        };
        out.push(Mapping {
            path: path.to_string(),
            deleted,
            dev,
            ino,
        });
    }
    out
}

/// The mappings of `maps` that are a library of the release's name `name`:
/// that name, or its stem's versioned file (`libgcc_s-<gcc>.so.1`,
/// `libc-2.17.so`).
fn mapped_as<'a>(mapped: &'a [Mapping], name: &str) -> Vec<&'a Mapping> {
    let stem = name.split(".so").next().unwrap_or(name);
    mapped
        .iter()
        .filter(|m| {
            let base = m.path.rsplit('/').next().unwrap_or("");
            base == name
                || base.starts_with(&format!("{stem}-"))
                || base.starts_with(&format!("{stem}.so"))
        })
        .collect()
}

/// The file at `path` below `root` is a 64-bit x86-64 ELF object (what the
/// x86-64 loader can load): its first 20 bytes, read through the judged
/// walk.
fn elf64_x86(root: &Path, path: &str) -> bool {
    let Ok(w) = walk_asked(root, path) else {
        return false;
    };
    if w.cached.mode & libc::S_IFMT != libc::S_IFREG {
        return false;
    }
    let Ok(f) =
        kernel_roots::reopen_fd(&w.file, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC)
    else {
        return false;
    };
    let mut h = [0u8; 20];
    let mut r = f.take(20);
    let mut n = 0;
    while n < h.len() {
        match r.read(&mut h[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    n == 20 && h[..4] == *b"\x7fELF" && h[4] == 2 && u16::from_le_bytes([h[18], h[19]]) == 62
}

/// Lot 2.7: what the next start of
/// a binary would load that the process whose executable mappings are
/// `maps` does not run — judged below `root` (`/`, or a test's tree), the
/// binary's own file (`exe`) aside:
/// - a file it maps replaced at its path (another inode there now, or
///   unlinked and another put in its place): [`LoaderChange::Replaced`];
/// - a library of the release's names it maps, or its interpreter's
///   `PT_INTERP` link ([`INTERP`], followed: the review of #666), that
///   the loader now finds at another place (the cache, then the default
///   directories and their `glibc-hwcaps`: the review of #666) — the
///   cache rewritten, a link retargeted, or nothing found any more:
///   [`LoaderChange::Resolves`];
/// - a directory `ldconfig`'s configuration names (or one of its
///   `glibc-hwcaps` the CPU reaches) holding a 64-bit x86-64 library of such
///   a name that it does not map: the next `ldconfig` may make it the one
///   loaded ([`LoaderChange::NewDir`]);
/// - what could not be read — the cache, a configuration file or
///   directory, a file system not asked: [`LoaderChange::Unjudged`] (the
///   review of #666: never "nothing there").
///
/// The review of #666: a replaced file is excused
/// (`packaged: true`) when a package transaction accounts for it — a
/// package database or journal ([`PACKAGE_DBS`], [`PACKAGE_JOURNALS`])
/// written after `started` (the process's start, wall clock) and after the
/// file was changed ([`TRANSACTION_SLACK_NS`] later still counts), or
/// written less than [`TRANSACTION_SETTLE_NS`] before `now` (a transaction
/// still running). A file replaced after the last transaction is judged,
/// however many transactions ran since the start. Every path is walked
/// with the judgment's one mount table, nothing asked of a file system not
/// asked. A record only: it never stops a start.
pub fn next_start_differs(
    root: &Path,
    maps: &str,
    exe: &str,
    started: std::time::SystemTime,
    cpu_level: u8,
) -> Vec<LoaderChange> {
    next_start_differs_at(
        root,
        maps,
        exe,
        started,
        cpu_level,
        std::time::SystemTime::now(),
    )
}

fn wall_ns(t: std::time::SystemTime) -> i128 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

/// [`next_start_differs`] at wall clock `now`.
pub fn next_start_differs_at(
    root: &Path,
    maps: &str,
    exe: &str,
    started: std::time::SystemTime,
    cpu_level: u8,
    now: std::time::SystemTime,
) -> Vec<LoaderChange> {
    let mut m = match Mounts::read() {
        Ok(m) => m,
        Err(e) => {
            return vec![LoaderChange::Unjudged {
                what: format!("this process's mount table was not read ({e})"),
            }];
        }
    };
    let (start_ns, now_ns) = (wall_ns(started), wall_ns(now));
    let last_transaction = PACKAGE_DBS
        .iter()
        .chain(PACKAGE_JOURNALS)
        .filter_map(|p| mtime_walked(root, p, &mut m))
        .max();
    let excused = |ctime_ns: i128| {
        last_transaction.is_some_and(|t| {
            (t > start_ns && ctime_ns <= t + TRANSACTION_SLACK_NS)
                || now_ns - t < TRANSACTION_SETTLE_NS
        })
    };
    let mapped: Vec<Mapping> = executable_mappings(maps)
        .into_iter()
        .filter(|m| m.path != exe)
        .collect();
    let is_mapped = |id: &FileId| match id {
        FileId::File { dev, ino, .. } => mapped.iter().any(|m| m.dev == *dev && m.ino == *ino),
        _ => false,
    };
    let mut out = Vec::new();
    for mp in &mapped {
        // unlinked since it was mapped: whatever file is there now is
        // another, whatever its inode number (a freed number is reused)
        if let FileId::File {
            dev, ino, ctime_ns, ..
        } = located(root, &mp.path, &mut m).0
        {
            if mp.deleted || (dev, ino) != (mp.dev, mp.ino) {
                out.push(LoaderChange::Replaced {
                    path: mp.path.clone(),
                    packaged: excused(ctime_ns),
                });
            }
        }
    }
    let li = loader_inputs_with(root, &mut m);
    for u in &li.unread {
        out.push(LoaderChange::Unjudged { what: u.clone() });
    }
    // a file the loader would take for `name` at `p`: the mapped one, or
    // one at a mapped path (replaced there: [`LoaderChange::Replaced`]'s);
    // else where it is
    let mut elsewhere = |p: &str, ours: &[&Mapping], out: &mut Vec<LoaderChange>| {
        let (id, at) = located(root, p, &mut m);
        match id {
            FileId::Unjudged(why) => {
                out.push(LoaderChange::Unjudged { what: why });
                None
            }
            FileId::Missing => Some(None),
            id if is_mapped(&id) => None,
            _ if at
                .as_deref()
                .is_some_and(|a| ours.iter().any(|o| o.path == a)) =>
            {
                None
            }
            _ => Some(Some(at.unwrap_or_else(|| p.to_string()))),
        }
    };
    for name in crate::start_check::EXPECTED_LIBS {
        let ours = mapped_as(&mapped, name);
        if ours.is_empty() {
            continue;
        }
        let before: Vec<String> = ours.iter().map(|o| o.path.clone()).collect();
        if INTERP.ends_with(&format!("/{name}")) {
            // the review of #666: the kernel opens the interpreter
            // by its `PT_INTERP` path, link followed
            if let Some(now) = elsewhere(INTERP, &ours, &mut out) {
                out.push(LoaderChange::Resolves {
                    lib: (*name).to_string(),
                    before,
                    now: now.into_iter().collect(),
                });
            }
            continue;
        }
        // what the loader opens: the cache's pick ([`loader_pick`]), or the
        // default directories' first the CPU's level takes
        let all = li.resolved.get(*name).cloned().unwrap_or_default();
        let pick = if li.searched.contains(*name) {
            all.iter()
                .find(|p| hwcaps_level(p).is_none_or(|l| l <= cpu_level))
        } else {
            loader_pick(&all, cpu_level).or(all.first())
        };
        match pick {
            None => out.push(LoaderChange::Resolves {
                lib: (*name).to_string(),
                before: before.clone(),
                now: Vec::new(),
            }),
            Some(p) => {
                if let Some(now) = elsewhere(p, &ours, &mut out) {
                    out.push(LoaderChange::Resolves {
                        lib: (*name).to_string(),
                        before: before.clone(),
                        now: now.into_iter().collect(),
                    });
                }
            }
        }
        for dir in &li.conf_dirs {
            for p in searched_in(dir, name) {
                if hwcaps_level(&p).is_some_and(|l| l > cpu_level) {
                    continue;
                }
                if matches!(elsewhere(&p, &ours, &mut out), Some(Some(_))) && elf64_x86(root, &p) {
                    out.push(LoaderChange::NewDir {
                        dir: dir.clone(),
                        libs: vec![(*name).to_string()],
                    });
                }
            }
        }
    }
    let mut seen = Vec::new();
    out.retain(|c| {
        let new = !seen.contains(c);
        if new {
            seen.push(c.clone());
        }
        new
    });
    out
}

/// Lot 2.7 (the mini-hunt): the entry the loader opens among a name's
/// cache entries, as glibc's `search_cache` takes it: the `glibc-hwcaps`
/// entry of the highest x86-64 level `cpu_level` reaches (the first of
/// that level; they come before the others), else the first entry outside
/// `glibc-hwcaps`. A subdirectory of another name is never taken. On a CPU
/// with x86-64-v3, a library put in `glibc-hwcaps/x86-64-v3/` (and the
/// cache rebuilt) is what the next start loads, whatever plain entry
/// follows it.
pub fn loader_pick(entries: &[String], cpu_level: u8) -> Option<&String> {
    let mut best: Option<(u8, &String)> = None;
    for p in entries {
        if let Some(l) = hwcaps_level(p).filter(|l| *l <= cpu_level) {
            if best.is_none_or(|(b, _)| l > b) {
                best = Some((l, p));
            }
        }
    }
    best.map(|(_, p)| p)
        .or_else(|| entries.iter().find(|p| !p.contains("/glibc-hwcaps/")))
}

/// The x86-64 level of a `glibc-hwcaps/x86-64-v<N>/` path (2 to 4).
fn hwcaps_level(path: &str) -> Option<u8> {
    let rest = path.split_once("/glibc-hwcaps/x86-64-v")?.1;
    match rest.as_bytes() {
        [l @ b'2'..=b'4', b'/', ..] => Some(l - b'0'),
        _ => None,
    }
}

/// Lot 2.7 (the mini-hunt): the x86-64 level (1 to 4) of the CPU whose
/// `/proc/cpuinfo` is `cpuinfo`, from its first `flags` line, as glibc
/// names the levels (`x86-64-v2`: `cx16 lahf_lm popcnt pni sse4_1 sse4_2
/// ssse3`; `-v3`: `avx avx2 bmi1 bmi2 f16c fma abm movbe xsave`; `-v4`: the
/// five `avx512` sets). A flag the kernel does not show (an OS that did not
/// enable AVX) is a level not reached. A `GLIBC_TUNABLES` mask is not read.
pub fn cpu_level(cpuinfo: &str) -> u8 {
    let flags: std::collections::HashSet<&str> = cpuinfo
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == "flags").then_some(v)
        })
        .unwrap_or("")
        .split_whitespace()
        .collect();
    let has = |set: &[&str]| set.iter().all(|f| flags.contains(f));
    const V2: &[&str] = &[
        "cx16", "lahf_lm", "popcnt", "pni", "sse4_1", "sse4_2", "ssse3",
    ];
    const V3: &[&str] = &[
        "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe", "xsave",
    ];
    const V4: &[&str] = &["avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"];
    match (has(V2), has(V3), has(V4)) {
        (true, true, true) => 4,
        (true, true, false) => 3,
        (true, false, _) => 2,
        _ => 1,
    }
}

/// Lot 2.7: [`next_start_differs`] for this process on this host — its
/// maps, its executable and the CPU's level read beneath the anchored
/// `/proc` ([`kernel_roots`]), its start from its `stat`. `Err` when one of them
/// cannot be read: nothing is judged then (a caller keeps what it had).
pub fn next_start_of_this_process() -> std::io::Result<Vec<LoaderChange>> {
    let maps = kernel_roots::read("/proc/self/maps", PROC_TABLE_MAX)?;
    let exe = kernel_roots::current_exe()?;
    let exe = exe.to_string_lossy();
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe);
    let start = crate::start_check::start_boot_ns(std::process::id())
        .ok_or_else(|| std::io::Error::other("this process's start not read"))?;
    let since = crate::start_check::boot_ns_now().saturating_sub(start);
    let started = std::time::SystemTime::now() - std::time::Duration::from_nanos(since);
    let cpu = kernel_roots::read("/proc/cpuinfo", PROC_TABLE_MAX)?;
    Ok(next_start_differs(
        Path::new("/"),
        &String::from_utf8_lossy(&maps),
        exe,
        started,
        cpu_level(&String::from_utf8_lossy(&cpu)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tree with the libraries `libs` (empty files) and the list `text`
    /// at `/etc/ld.so.preload` (none: `None`).
    fn tree(libs: &[&str], text: Option<&[u8]>) -> tempfile::TempDir {
        let d = tempfile::tempdir().expect("tempdir");
        for l in libs {
            let p = d.path().join(l.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"").unwrap();
        }
        if let Some(t) = text {
            std::fs::create_dir_all(d.path().join("etc")).unwrap();
            std::fs::write(d.path().join("etc/ld.so.preload"), t).unwrap();
        }
        d
    }

    fn judge(d: &tempfile::TempDir) -> Verdict {
        judge_in(d.path(), Path::new(PRELOAD_PATH))
    }

    /// Lot 377 (named): a list that names a file that exists — by path,
    /// by a bare name in a system library directory, through `$LIB` or
    /// `${PLATFORM}`, after a `:` — loads it into every start; one that
    /// is absent, empty, comments only, or names no file that exists,
    /// loads nothing; one that cannot be read as a list is not judged.
    /// The same cases as install.sh's `preload_check`
    /// (`install_refuses_a_loadable_preload_list_and_notes_an_inert_one`).
    #[test]
    fn a_preload_list_is_judged_by_the_files_its_names_resolve_to() {
        let libs = [
            "/usr/lib/x86_64-linux-gnu/libnnlog.so",
            "/opt/v/lib64/libv.so",
            "/opt/v/x86_64/libp.so",
        ];
        assert_eq!(judge(&tree(&libs, None)), Verdict::Absent);
        for (text, names) in [
            (&b""[..], 0),
            (b"  \n\t\n", 0),
            (b"# /opt/v/lib64/libv.so\n", 0),
            (b"/nope/x.so  libmissing.so:/also/no.so\n", 3),
            (b"libv.so # not in a system directory\n", 1),
        ] {
            assert_eq!(
                judge(&tree(&libs, Some(text))),
                Verdict::Inert { names },
                "{}",
                String::from_utf8_lossy(text)
            );
        }
        for (text, want) in [
            (
                &b"libnnlog.so\n"[..],
                "/usr/lib/x86_64-linux-gnu/libnnlog.so",
            ),
            (b"/opt/v/$LIB/libv.so", "/opt/v/lib64/libv.so"),
            (b"/opt/v/${PLATFORM}/libp.so # c\n", "/opt/v/x86_64/libp.so"),
            (b"a.so:/opt/v/lib64/libv.so\n", "/opt/v/lib64/libv.so"),
            (b"opt/v/lib64/libv.so\n", "/opt/v/lib64/libv.so"),
        ] {
            assert_eq!(
                judge(&tree(&libs, Some(text))),
                Verdict::Loads(vec![want.to_string()]),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
        // the mini-hunt's variants: CRLF lines, `${LIB}`, a list that is a
        // symbolic link to one (followed, as the loader opens it), a name
        // that is a dangling link (nothing loads)
        // the review of #666: glibc splits on ": \t\n" only — a CR
        // is part of the name, the file named with it is what loads
        let crlf = tree(&libs, Some(b"libnnlog.so\r\n"));
        std::fs::write(
            crlf.path().join("usr/lib/x86_64-linux-gnu/libnnlog.so\r"),
            b"",
        )
        .unwrap();
        assert_eq!(
            judge(&crlf),
            Verdict::Loads(vec!["/usr/lib/x86_64-linux-gnu/libnnlog.so\r".to_string()])
        );
        assert_eq!(
            judge(&tree(&libs, Some(b"/opt/v/${LIB}/libv.so\n"))),
            Verdict::Loads(vec!["/opt/v/lib64/libv.so".to_string()])
        );
        let d = tree(&libs, None);
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        std::fs::write(d.path().join("vendor.list"), b"libnnlog.so\n").unwrap();
        std::os::unix::fs::symlink(
            d.path().join("vendor.list"),
            d.path().join("etc/ld.so.preload"),
        )
        .unwrap();
        assert!(matches!(judge(&d), Verdict::Loads(_)), "a linked list");
        let d = tree(&libs, Some(b"/opt/v/dangling.so\n"));
        std::os::unix::fs::symlink("/nonexistent/x.so", d.path().join("opt/v/dangling.so"))
            .unwrap();
        assert_eq!(judge(&d), Verdict::Inert { names: 1 }, "a dangling link");
        // a list that is no regular file, or too large: not judged
        let d = tree(&libs, None);
        std::fs::create_dir_all(d.path().join("etc/ld.so.preload")).unwrap();
        assert!(matches!(judge(&d), Verdict::Unjudged(_)), "a directory");
        let big = vec![b'a'; PRELOAD_MAX as usize + 1];
        assert!(
            matches!(judge(&tree(&libs, Some(&big))), Verdict::Unjudged(w) if w.contains("larger")),
            "too large"
        );
    }

    /// Lot 385 (the review of #593, named): a name whose file sits in a
    /// directory this user cannot search is no absent file. `nn-admin
    /// host-check` without root read such a list as loading nothing (`OK`)
    /// where root sees the library. By path, through `$LIB`, by a bare name
    /// in a system library directory, through a symbolic link: `Unseen`,
    /// never `Inert`; a file found by another name still `Loads`; a path
    /// through a regular file (`ENOTDIR`) is absent for every caller. (As
    /// root every directory is searched: the test needs another user.)
    #[test]
    fn a_name_this_user_cannot_look_at_is_unseen_not_absent() {
        use std::io::ErrorKind::PermissionDenied;
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root searches every directory");
            return;
        }
        let libs = [
            "/secret/libhook.so",
            "/secret/lib64/libhook.so",
            "/usr/lib64/libhook2.so",
            "/usr/lib/x86_64-linux-gnu/libnnlog.so",
            "/opt/v/file",
        ];
        let d = tree(&libs, None);
        std::os::unix::fs::symlink(
            d.path().join("secret/libhook.so"),
            d.path().join("opt/v/link.so"),
        )
        .unwrap();
        let list = |text: &[u8]| {
            std::fs::create_dir_all(d.path().join("etc")).unwrap();
            std::fs::write(d.path().join("etc/ld.so.preload"), text).unwrap();
            judge(&d)
        };
        let shut = |mode: u32| {
            for dir in ["secret", "usr/lib64"] {
                std::fs::set_permissions(d.path().join(dir), std::fs::Permissions::from_mode(mode))
                    .unwrap();
            }
        };
        shut(0o000);
        let by_path = list(b"/secret/libhook.so\n");
        let by_lib = list(b"/secret/$LIB/libhook.so\n");
        let bare = list(b"libhook2.so\n");
        let linked = list(b"/opt/v/link.so\n");
        let also_found = list(b"/secret/libhook.so libnnlog.so\n");
        let not_a_dir = list(b"/opt/v/file/x.so\n");
        shut(0o755);
        let unseen = |p: &str| Verdict::Unseen(vec![(p.to_string(), PermissionDenied)]);
        assert_eq!(by_path, unseen("/secret/libhook.so"), "by path");
        assert!(
            matches!(&by_lib, Verdict::Unseen(p) if p.len() == 5
                && p.iter().all(|(c, k)| c.starts_with("/secret/") && *k == PermissionDenied)),
            "through $LIB: {by_lib:?}"
        );
        // the review of #666: and its glibc-hwcaps subdirectories,
        // searched before it
        assert_eq!(
            bare,
            Verdict::Unseen(
                searched_in("/usr/lib64", "libhook2.so")
                    .into_iter()
                    .map(|p| (p, PermissionDenied))
                    .collect()
            ),
            "a bare name"
        );
        assert_eq!(linked, unseen("/opt/v/link.so"), "through a link");
        assert_eq!(
            also_found,
            Verdict::Loads(vec!["/usr/lib/x86_64-linux-gnu/libnnlog.so".to_string()]),
            "a file found by another name"
        );
        assert_eq!(not_a_dir, Verdict::Inert { names: 1 }, "ENOTDIR");
        // searchable again: what root sees
        assert_eq!(
            list(b"/secret/libhook.so\n"),
            Verdict::Loads(vec!["/secret/libhook.so".to_string()])
        );
    }

    /// A FIFO at the list's path is not opened for a writer: the read
    /// returns at once, as not a regular file.
    #[test]
    fn a_fifo_list_is_not_waited_on() {
        let d = tree(&[], None);
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        let p = d.path().join("etc/ld.so.preload");
        let c = std::ffi::CString::new(p.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(matches!(judge(&d), Verdict::Unjudged(w) if w.contains("FIFO")));
    }
    /// A loader's cache of the new format with `entries` (flags, name,
    /// path), after `prefix` (an old format's bytes, or nothing).
    fn cache_bytes(prefix: &[u8], entries: &[(u32, &str, &str)]) -> Vec<u8> {
        let strings_at = CACHE_HEADER + entries.len() * CACHE_ENTRY;
        let mut strings = Vec::new();
        let mut table = Vec::new();
        for (flags, k, v) in entries {
            let ko = (strings_at + strings.len()) as u32;
            strings.extend_from_slice(k.as_bytes());
            strings.push(0);
            let vo = (strings_at + strings.len()) as u32;
            strings.extend_from_slice(v.as_bytes());
            strings.push(0);
            table.extend_from_slice(&flags.to_le_bytes());
            table.extend_from_slice(&ko.to_le_bytes());
            table.extend_from_slice(&vo.to_le_bytes());
            table.extend_from_slice(&[0u8; 12]);
        }
        let mut b = prefix.to_vec();
        b.extend_from_slice(CACHE_MAGIC);
        b.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        b.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        b.extend_from_slice(&[2, 0, 0, 0]);
        b.extend_from_slice(&[0u8; 16]);
        b.extend(table);
        b.extend(strings);
        b
    }

    fn put(d: &tempfile::TempDir, path: &str, bytes: &[u8]) {
        let p = d.path().join(path.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    /// Lot 2.7 (named): the loader's cache is read as glibc writes it
    /// — the new format alone or after the old one, the x86-64 entries
    /// only — and a cache cut short, or none of that format, is no cache.
    #[test]
    fn the_loader_s_cache_is_read_as_glibc_writes_it() {
        let entries = [
            (FLAGS_X8664, "libhook.so", "/usr/local/lib/libhook.so"),
            (0x0003, "libhook.so", "/usr/lib/i386-linux-gnu/libhook.so"),
            (
                FLAGS_X8664,
                "libc.so.6",
                "/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/libc.so.6",
            ),
            (FLAGS_X8664, "libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"),
        ];
        let want = vec![
            (
                "libhook.so".to_string(),
                "/usr/local/lib/libhook.so".to_string(),
            ),
            (
                "libc.so.6".to_string(),
                "/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/libc.so.6".to_string(),
            ),
            (
                "libc.so.6".to_string(),
                "/lib/x86_64-linux-gnu/libc.so.6".to_string(),
            ),
        ];
        assert_eq!(cache_entries(&cache_bytes(&[], &entries)), Ok(want.clone()));
        let old = [b"ld.so-1.7.0".as_slice(), &[0u8; 5]].concat();
        assert_eq!(cache_entries(&cache_bytes(&old, &entries)), Ok(want));
        let b = cache_bytes(&[], &entries);
        assert!(cache_entries(&b[..CACHE_HEADER + 10]).is_err(), "cut short");
        assert!(
            cache_entries(b"ld.so-1.7.0\0\0\0\0\0").is_err(),
            "the old format alone"
        );
        let mut big = b.clone();
        big[28] = 3;
        assert!(cache_entries(&big).is_err(), "big-endian");
        // this host's own cache, when it has one of that format
        if let Ok(e) = cache_in(Path::new("/")) {
            if !e.is_empty() {
                assert!(
                    e.iter()
                        .any(|(k, v)| k == "libc.so.6" && v.ends_with("/libc.so.6")),
                    "this host's cache maps libc.so.6"
                );
            }
        }
    }

    /// Lot 2.7 (named; the re-check of #582): a bare name in
    /// the preload list is looked up as the loader looks it up — in its
    /// cache (`/usr/local/lib` after `ldconfig`) — and in each directory
    /// `ldconfig`'s configuration names (`ld.so.conf.d`, what the next
    /// `ldconfig` makes loadable), not only in the default directories. On
    /// main both lists were `Inert` (`OK` for the host check, nothing for
    /// the watchdog's gate to compare).
    #[test]
    fn a_bare_preload_name_resolves_through_the_cache_and_ld_so_conf_d() {
        let d = tree(
            &["/usr/local/lib/libhook.so", "/opt/vendor/lib/libv2.so"],
            None,
        );
        put(
            &d,
            LD_CACHE,
            &cache_bytes(
                &[],
                &[(FLAGS_X8664, "libhook.so", "/usr/local/lib/libhook.so")],
            ),
        );
        put(
            &d,
            LD_CONF,
            b"# the distribution's\ninclude /etc/ld.so.conf.d/*.conf\n",
        );
        put(
            &d,
            "/etc/ld.so.conf.d/vendor.conf",
            b"/opt/vendor/lib\n/usr/lib\n",
        );
        let list = |text: &[u8]| {
            put(&d, PRELOAD_PATH, text);
            judge(&d)
        };
        assert_eq!(
            list(b"libhook.so\n"),
            Verdict::Loads(vec!["/usr/local/lib/libhook.so".to_string()])
        );
        assert_eq!(
            list(b"libv2.so\n"),
            Verdict::Loads(vec!["/opt/vendor/lib/libv2.so".to_string()])
        );
        assert_eq!(list(b"libnone.so\n"), Verdict::Inert { names: 1 });
        let c = candidates_in(d.path(), "libhook.so");
        assert!(
            c.contains(&"/usr/local/lib/libhook.so".to_string()),
            "{c:?}"
        );
        assert!(
            c.contains(&"/opt/vendor/lib/libhook.so".to_string()),
            "{c:?}"
        );
        assert!(c.contains(&"/usr/lib/libhook.so".to_string()), "{c:?}");
        let mut u = c.clone();
        u.sort();
        u.dedup();
        assert_eq!(u.len(), c.len(), "no path twice: {c:?}");
        // a name with a `/` is never looked up
        assert_eq!(
            candidates_in(d.path(), "/opt/x/libhook.so"),
            ["/opt/x/libhook.so"]
        );
    }

    /// Lot 2.7: `ldconfig`'s configuration as `ldconfig` reads it —
    /// comments, `hwcap`, an old `dir=type`, several directories on a line,
    /// relative and nested includes, a `?` pattern — bounded: a file that
    /// includes itself is read once, a FIFO is not waited on.
    #[test]
    fn ld_so_conf_is_read_as_ldconfig_reads_it_and_bounded() {
        let d = tree(&[], None);
        put(
            &d,
            LD_CONF,
            b"include ld.so.conf.d/*.conf\n/usr/lib/a # c\n  hwcap 0 x\n/opt/b=libc6\n\
              /opt/c:/opt/d, /opt/e/\nnot/absolute\ninclude /etc/one?.conf\n",
        );
        put(
            &d,
            "/etc/ld.so.conf.d/10-x.conf",
            b"/opt/x\ninclude ../ld.so.conf ../two.conf\n",
        );
        put(&d, "/etc/two.conf", b"/opt/two\n");
        put(&d, "/etc/ld.so.conf.d/.hidden.conf", b"/opt/hidden\n");
        put(&d, "/etc/ld.so.conf.d/20-y.txt", b"/opt/txt\n");
        put(&d, "/etc/one1.conf", b"/opt/one\n");
        let c = conf_in(d.path());
        assert_eq!(
            c.dirs,
            [
                "/opt/x",
                "/opt/two",
                "/usr/lib/a",
                "/opt/b",
                "/opt/c",
                "/opt/d",
                "/opt/e",
                "/opt/one"
            ]
        );
        assert_eq!(
            c.files,
            [
                "/etc/ld.so.conf",
                "/etc/ld.so.conf.d/10-x.conf",
                "/etc/two.conf",
                "/etc/one1.conf"
            ]
        );
        assert!(c.unread.is_empty(), "{:?}", c.unread);
        // a chain of includes deeper than the bound: noted, not followed
        let deep = tree(&[], None);
        put(&deep, LD_CONF, b"include /etc/c1.conf\n");
        for i in 1..=6 {
            let text = format!("/opt/d{i}\ninclude /etc/c{}.conf\n", i + 1);
            put(&deep, &format!("/etc/c{i}.conf"), text.as_bytes());
        }
        let c = conf_in(deep.path());
        assert_eq!(
            c.dirs,
            ["/opt/d1", "/opt/d2", "/opt/d3", "/opt/d4"],
            "{c:?}"
        );
        assert!(
            c.unread.iter().any(|u| u.contains("past the bounds")),
            "{:?}",
            c.unread
        );
        // a FIFO among the includes: noted, not waited on
        let fifo = d.path().join("etc/ld.so.conf.d/30-fifo.conf");
        let cs = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(cs.as_ptr(), 0o600) }, 0);
        let c = conf_in(d.path());
        assert!(
            c.unread.iter().any(|u| u.contains("30-fifo.conf")),
            "{:?}",
            c.unread
        );
        for (pat, name, m) in [
            ("*.conf", "a.conf", true),
            ("*.conf", "a.conf~", false),
            ("*.conf", "x.y.conf", true),
            ("one?.conf", "one1.conf", true),
            ("one?.conf", "one.conf", false),
            (
                "*a*a*a*a*a*b",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                false,
            ),
            ("**", "", true),
        ] {
            assert_eq!(
                wild_match(pat.as_bytes(), name.as_bytes()),
                m,
                "{pat} {name}"
            );
        }
    }

    /// Lot 2.7 (named; the re-check of #582): nothing is
    /// asked of a file system that may never answer — a FUSE daemon, a
    /// network or automounted one, a mount the table does not show: a name
    /// that reaches one is not judged, never waited on (on main the judge
    /// `stat`ed it, and a FUSE daemon that does not answer blocked it for
    /// good); a name found elsewhere still loads.
    #[test]
    fn a_name_on_a_file_system_that_may_not_answer_is_not_asked() {
        let m = Mounts::of(
            "22 1 0:21 / /proc rw - proc proc rw\n\
             25 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             40 25 0:44 / /mnt/s rw - fuse.sshfs u@h: rw\n\
             41 25 0:45 / /mnt/n rw - nfs4 h:/x rw\n\
             42 25 0:46 / /mnt/a rw - autofs systemd-1 rw\n\
             43 25 0:47 / /mnt/f rw - fuseblk /dev/sdb1 rw\n\
             44 25 0:48 / /mnt/g rw - fuse /dev/fuse rw\n",
        );
        let mut m = Mounts { reread: true, ..m };
        assert!(m.asked(25) && m.asked(22));
        for id in [40, 41, 42, 43, 44, 99] {
            assert!(!m.asked(id), "{id}");
        }
        assert!(not_asked("fuse") && !not_asked("ext4") && !not_asked("overlay"));
        // the walk stops at a file system it does not ask: the tree's own,
        // here
        let d = tree(
            &["/opt/v/libv.so", "/usr/lib/x86_64-linux-gnu/libnnlog.so"],
            None,
        );
        put(&d, PRELOAD_PATH, b"/opt/v/libv.so\n");
        let dir = std::fs::File::open(d.path().join("opt")).unwrap();
        let id = kernel_roots::cached(&dir).unwrap().mnt_id;
        let mut refused = Mounts {
            known: vec![id],
            refused: vec![id],
            reread: true,
        };
        let v = judge_in_with(d.path(), Path::new(PRELOAD_PATH), &mut refused);
        assert!(
            matches!(&v, Verdict::Unjudged(w) if w.contains("/opt/v/libv.so") && w.contains("not asked")),
            "{v:?}"
        );
        let e = walk_asked_with(d.path(), "/opt/v/libv.so", &mut refused).unwrap_err();
        assert!(refused_err(&e), "{e:?}");
        assert_eq!(
            judge(&d),
            Verdict::Loads(vec!["/opt/v/libv.so".to_string()])
        );
    }

    fn refused_err(e: &std::io::Error) -> bool {
        refused(e)
    }

    /// A host tree with the release's libraries in Debian's layout, its
    /// cache mapping them, and a package database.
    fn loader_tree() -> tempfile::TempDir {
        let libs = [
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib/x86_64-linux-gnu/libgcc_s.so.1",
            "/lib/x86_64-linux-gnu/libm.so.6",
            "/lib64/ld-linux-x86-64.so.2",
        ];
        let d = tree(&libs, None);
        put(
            &d,
            LD_CACHE,
            &cache_bytes(
                &[],
                &[
                    (FLAGS_X8664, "libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"),
                    (
                        FLAGS_X8664,
                        "libgcc_s.so.1",
                        "/lib/x86_64-linux-gnu/libgcc_s.so.1",
                    ),
                ],
            ),
        );
        put(&d, LD_CONF, b"include /etc/ld.so.conf.d/*.conf\n");
        put(
            &d,
            "/etc/ld.so.conf.d/x86_64-linux-gnu.conf",
            b"/lib/x86_64-linux-gnu\n",
        );
        put(&d, "/var/lib/dpkg/status", b"Package: libc6\n");
        // the review of #666: the last package transaction ran an hour
        // before the start (a database written just now is a transaction
        // that may still run)
        aged(&d, "/var/lib/dpkg/status", -3600);
        d
    }

    /// The file at `path` in the tree last modified `secs` from now.
    fn aged(d: &tempfile::TempDir, path: &str, secs: i64) {
        let t = if secs < 0 {
            std::time::SystemTime::now() - std::time::Duration::from_secs(secs.unsigned_abs())
        } else {
            std::time::SystemTime::now() + std::time::Duration::from_secs(secs as u64)
        };
        std::fs::File::options()
            .write(true)
            .open(d.path().join(path.trim_start_matches('/')))
            .unwrap()
            .set_modified(t)
            .unwrap();
    }

    /// Lot 2.7 (named): what the loader gives our next start, read at
    /// two moments: a release library resolved to another file (the cache
    /// rewritten by `ldconfig`), a directory of `ld.so.conf.d` new and
    /// holding a release library's name, a library replaced at its path
    /// with no package database changed — each degrades; the same
    /// replacement during a package's transaction, or the cache rewritten
    /// with nothing resolved elsewhere, is a record only. Nothing at all
    /// when nothing changed.
    #[test]
    fn a_release_library_moved_or_replaced_at_its_path_is_judged() {
        let d = loader_tree();
        let base = loader_inputs_in(d.path());
        assert_eq!(
            base.resolved["libc.so.6"],
            ["/lib/x86_64-linux-gnu/libc.so.6"],
            "{base:?}"
        );
        assert_eq!(
            base.resolved["libm.so.6"],
            ["/lib/x86_64-linux-gnu/libm.so.6"],
            "not in the cache: the default directories"
        );
        assert!(base.libs.contains_key(INTERP));
        assert!(base.unread.is_empty(), "{:?}", base.unread);
        assert!(loader_changes_in(d.path(), &base, &loader_inputs_in(d.path())).is_empty());

        // 1. the cache rewritten: libgcc_s.so.1 now resolves to a vendor's
        //    directory under /usr/lib
        put(&d, "/usr/lib/evil/libgcc_s.so.1", b"x");
        put(
            &d,
            LD_CACHE,
            &cache_bytes(
                &[],
                &[
                    (FLAGS_X8664, "libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"),
                    (FLAGS_X8664, "libgcc_s.so.1", "/usr/lib/evil/libgcc_s.so.1"),
                ],
            ),
        );
        let ch = loader_changes_in(d.path(), &base, &loader_inputs_in(d.path()));
        let moved = ch
            .iter()
            .find(|c| matches!(c, LoaderChange::Resolves { lib, .. } if lib == "libgcc_s.so.1"))
            .unwrap_or_else(|| panic!("{ch:?}"));
        assert!(moved.degrades());
        assert!(
            moved.detail().contains("/usr/lib/evil/libgcc_s.so.1"),
            "{}",
            moved.detail()
        );
        assert!(
            ch.contains(&LoaderChange::Config {
                path: LD_CACHE.into()
            }),
            "{ch:?}"
        );

        // 2. a new ld.so.conf.d directory holding a release library's name,
        //    the cache not rebuilt yet
        let d = loader_tree();
        let base = loader_inputs_in(d.path());
        put(&d, "/usr/lib/evil/libc.so.6", b"x");
        put(&d, "/etc/ld.so.conf.d/00-evil.conf", b"/usr/lib/evil\n");
        let ch = loader_changes_in(d.path(), &base, &loader_inputs_in(d.path()));
        assert!(
            ch.contains(&LoaderChange::NewDir {
                dir: "/usr/lib/evil".into(),
                libs: vec!["libc.so.6".into()],
            }),
            "{ch:?}"
        );
        assert!(ch.iter().any(LoaderChange::degrades));
        // a new directory holding none of them: a record only
        let d = loader_tree();
        let base = loader_inputs_in(d.path());
        put(&d, "/opt/app/lib/libapp.so", b"x");
        put(&d, "/etc/ld.so.conf.d/50-app.conf", b"/opt/app/lib\n");
        let ch = loader_changes_in(d.path(), &base, &loader_inputs_in(d.path()));
        assert!(
            !ch.is_empty() && !ch.iter().any(LoaderChange::degrades),
            "{ch:?}"
        );

        // 3. replaced at its path: renamed over (another inode)
        let d = loader_tree();
        let base = loader_inputs_in(d.path());
        put(&d, "/lib/x86_64-linux-gnu/libgcc_s.so.1.new", b"trojan");
        std::fs::rename(
            d.path().join("lib/x86_64-linux-gnu/libgcc_s.so.1.new"),
            d.path().join("lib/x86_64-linux-gnu/libgcc_s.so.1"),
        )
        .unwrap();
        let ch = loader_changes_in(d.path(), &base, &loader_inputs_in(d.path()));
        assert_eq!(
            ch,
            [LoaderChange::Replaced {
                path: "/lib/x86_64-linux-gnu/libgcc_s.so.1".into(),
                packaged: false
            }]
        );
        assert!(ch[0].degrades());
        // the same during a package's transaction: a record only
        put(&d, "/var/lib/dpkg/status", b"Package: libc6\nVersion: 2\n");
        let ch = loader_changes_in(d.path(), &base, &loader_inputs_in(d.path()));
        assert_eq!(
            ch,
            [LoaderChange::Replaced {
                path: "/lib/x86_64-linux-gnu/libgcc_s.so.1".into(),
                packaged: true
            }]
        );
        assert!(!ch[0].degrades());
        // the interpreter written in place (its ctime moves)
        let d = loader_tree();
        let base = loader_inputs_in(d.path());
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(d.path().join("lib64/ld-linux-x86-64.so.2"), b"y").unwrap();
        let ch = loader_changes_in(d.path(), &base, &loader_inputs_in(d.path()));
        assert_eq!(
            ch,
            [LoaderChange::Replaced {
                path: INTERP.into(),
                packaged: false
            }]
        );
    }
    /// The first bytes of an ELF object of class `class` (2: 64-bit) for
    /// x86-64.
    fn elf(class: u8) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = class;
        h[5] = 1;
        h[18] = 62;
        h
    }

    /// A maps line for the tree's file at `path` (its host path), mapped
    /// executable.
    fn maps_line(d: &tempfile::TempDir, path: &str) -> String {
        let m = std::fs::metadata(d.path().join(path.trim_start_matches('/'))).unwrap();
        format!(
            "7f0000000000-7f0000001000 r-xp 00000000 {:02x}:{:02x} {} {path}\n",
            libc::major(m.dev()),
            libc::minor(m.dev()),
            m.ino()
        )
    }

    /// Lot 2.7 (the mini-hunt): the loader's pick among a name's cache
    /// entries follows the CPU's x86-64 level, and the level is read from
    /// the `flags` line as glibc names the levels.
    #[test]
    fn the_loader_s_pick_follows_the_cpu_s_x86_64_level() {
        let e = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let all = e(&[
            "/usr/lib64/glibc-hwcaps/x86-64-v4/libz.so.1",
            "/usr/lib64/glibc-hwcaps/x86-64-v2/libz.so.1",
            "/usr/lib64/glibc-hwcaps/x86-64-v3/libz.so.1",
            "/usr/lib64/glibc-hwcaps/x86-64-v3/libz.so.1.other",
            "/usr/lib64/glibc-hwcaps/power10/libz.so.1",
            "/usr/lib64/libz.so.1",
            "/usr/lib/libz.so.1",
        ]);
        let pick = |l| loader_pick(&all, l).map(String::as_str);
        assert_eq!(pick(1), Some("/usr/lib64/libz.so.1"));
        assert_eq!(pick(2), Some("/usr/lib64/glibc-hwcaps/x86-64-v2/libz.so.1"));
        assert_eq!(pick(3), Some("/usr/lib64/glibc-hwcaps/x86-64-v3/libz.so.1"));
        assert_eq!(pick(4), Some("/usr/lib64/glibc-hwcaps/x86-64-v4/libz.so.1"));
        let only = e(&["/usr/lib64/glibc-hwcaps/x86-64-v3/libz.so.1"]);
        assert_eq!(
            loader_pick(&only, 2),
            None,
            "no level reached, no plain entry"
        );
        let odd = e(&[
            "/x/glibc-hwcaps/x86-64-v5/l",
            "/x/glibc-hwcaps/x86-64-v3l/l",
        ]);
        assert_eq!(loader_pick(&odd, 4), None, "not a level glibc names");
        let v1 = e(&["/x/glibc-hwcaps/x86-64-v1/l", "/x/l"]);
        assert_eq!(
            loader_pick(&v1, 4).map(String::as_str),
            Some("/x/l"),
            "the baseline has no glibc-hwcaps subdirectory"
        );

        let v2 = "cx16 lahf_lm popcnt pni sse4_1 sse4_2 ssse3";
        let v3 = "avx avx2 bmi1 bmi2 f16c fma abm movbe xsave";
        let v4 = "avx512f avx512bw avx512cd avx512dq avx512vl";
        let info = |flags: &str| {
            format!(
                "processor\t: 0\nflags\t\t: fpu {flags}\n\nprocessor\t: 1\nflags\t\t: {v2} {v3} {v4}\n"
            )
        };
        assert_eq!(cpu_level(&info("sse2")), 1);
        assert_eq!(cpu_level(&info(v2)), 2);
        assert_eq!(cpu_level(&info(&format!("{v2} {v3}"))), 3);
        assert_eq!(cpu_level(&info(&format!("{v2} {v3} {v4}"))), 4);
        let no_xsave = v3.replace("xsave", "");
        assert_eq!(
            cpu_level(&info(&format!("{v2} {no_xsave}"))),
            2,
            "AVX not enabled by the OS"
        );
        let no_pni = v2.replace("pni", "");
        assert_eq!(
            cpu_level(&info(&format!("{no_pni} {v3} {v4}"))),
            1,
            "a level needs the ones below"
        );
        assert_eq!(cpu_level(""), 1);
    }

    /// Lot 2.7 (named: "a library replaced at its
    /// path, `ld.so.cache`, `ld.so.conf.d`"): what the next start of our
    /// binary would load that the running one does not map — a library
    /// replaced at its path, the cache rewritten to resolve a release
    /// library elsewhere, a directory of `ld.so.conf.d` holding a 64-bit
    /// library of such a name — each differs; the same host as at the
    /// start, a 32-bit or non-ELF file of that name, a library the binary
    /// does not link, or any change after a package database moved: none.
    /// On main nothing compared them (the start check accepts a root-owned
    /// file of an expected name in any system library directory).
    #[test]
    fn what_the_next_start_would_load_is_compared_with_what_runs() {
        let d = loader_tree();
        let maps = |d: &tempfile::TempDir| {
            [
                "/usr/local/bin/northnarrow-agent",
                "/lib/x86_64-linux-gnu/libc.so.6",
                "/lib/x86_64-linux-gnu/libgcc_s.so.1",
                "/lib64/ld-linux-x86-64.so.2",
            ]
            .iter()
            .map(|p| {
                if !d.path().join(p.trim_start_matches('/')).exists() {
                    put(d, p, b"bin");
                }
                maps_line(d, p)
            })
            .collect::<String>()
        };
        let exe = "/usr/local/bin/northnarrow-agent";
        let m = maps(&d);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let start = std::time::SystemTime::now();
        let differs =
            |d: &tempfile::TempDir, m: &str| next_start_differs(d.path(), m, exe, start, 1);
        assert_eq!(differs(&d, &m), [], "the host as at the start");

        // 1. replaced at its path (renamed over)
        put(&d, "/lib/x86_64-linux-gnu/x.new", b"trojan");
        std::fs::rename(
            d.path().join("lib/x86_64-linux-gnu/x.new"),
            d.path().join("lib/x86_64-linux-gnu/libgcc_s.so.1"),
        )
        .unwrap();
        let ch = differs(&d, &m);
        assert!(
            ch.contains(&LoaderChange::Replaced {
                path: "/lib/x86_64-linux-gnu/libgcc_s.so.1".into(),
                packaged: false
            }),
            "{ch:?}"
        );
        assert!(ch.iter().all(LoaderChange::degrades), "{ch:?}");
        // the same once a package database moved after the start (after
        // the file was replaced): a package's transaction accounts for it —
        // the difference stays, excused (the review of #666: no
        // silence of the whole judgment)
        put(
            &d,
            "/var/lib/dpkg/status",
            b"Package: libgcc-s1\nVersion: 2\n",
        );
        assert_eq!(
            differs(&d, &m),
            [LoaderChange::Replaced {
                path: "/lib/x86_64-linux-gnu/libgcc_s.so.1".into(),
                packaged: true
            }],
            "a package's transaction"
        );
        assert!(differs(&d, &m).iter().all(|c| !c.degrades()));

        // 2. the cache rewritten: libgcc_s.so.1 resolves to another file
        let d = loader_tree();
        let m = maps(&d);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let start = std::time::SystemTime::now();
        put(&d, "/usr/lib/evil/libgcc_s.so.1", &elf(2));
        put(
            &d,
            LD_CACHE,
            &cache_bytes(
                &[],
                &[
                    (FLAGS_X8664, "libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"),
                    (FLAGS_X8664, "libgcc_s.so.1", "/usr/lib/evil/libgcc_s.so.1"),
                ],
            ),
        );
        let ch = next_start_differs(d.path(), &m, exe, start, 1);
        assert_eq!(
            ch,
            [LoaderChange::Resolves {
                lib: "libgcc_s.so.1".into(),
                before: vec!["/lib/x86_64-linux-gnu/libgcc_s.so.1".into()],
                now: vec!["/usr/lib/evil/libgcc_s.so.1".into()],
            }]
        );
        assert!(ch[0].detail().contains("/usr/lib/evil/libgcc_s.so.1"));
        // both in the cache: the first is the one loaded (ldconfig puts the
        // directories of ld.so.conf.d before the system ones)
        let cache_at = |first: &str, second: &str, level: u8| {
            put(
                &d,
                LD_CACHE,
                &cache_bytes(
                    &[],
                    &[
                        (FLAGS_X8664, "libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"),
                        (FLAGS_X8664, "libgcc_s.so.1", first),
                        (FLAGS_X8664, "libgcc_s.so.1", second),
                    ],
                ),
            );
            next_start_differs(d.path(), &m, exe, start, level)
        };
        let cache = |first: &str, second: &str| cache_at(first, second, 1);
        let sys = "/lib/x86_64-linux-gnu/libgcc_s.so.1";
        let evil = "/usr/lib/evil/libgcc_s.so.1";
        assert_eq!(cache(evil, sys).len(), 1, "the vendor's first");
        assert_eq!(cache(sys, evil), [], "the system's first");
        let v3 = "/usr/lib/glibc-hwcaps/x86-64-v3/libgcc_s.so.1";
        put(&d, v3, &elf(2));
        assert_eq!(cache(v3, sys), [], "a hwcaps entry first, a CPU below v3");
        assert_eq!(cache_at(v3, sys, 2), [], "a CPU at x86-64-v2");
        // the mini-hunt: on a CPU that has x86-64-v3 the loader takes it
        for level in [3, 4] {
            assert_eq!(
                cache_at(v3, sys, level),
                [LoaderChange::Resolves {
                    lib: "libgcc_s.so.1".into(),
                    before: vec![sys.into()],
                    now: vec![v3.into()],
                }],
                "a CPU at level {level}"
            );
        }

        // 3. ld.so.conf.d names a directory holding a 64-bit libc.so.6
        let d = loader_tree();
        let m = maps(&d);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let start = std::time::SystemTime::now();
        put(
            &d,
            "/etc/ld.so.conf.d/00-x.conf",
            b"/usr/lib/evil\n/usr/lib32\n/opt/txt\n",
        );
        put(&d, "/usr/lib32/libc.so.6", &elf(1));
        put(&d, "/opt/txt/libc.so.6", b"not an ELF object");
        assert_eq!(
            next_start_differs(d.path(), &m, exe, start, 1),
            [],
            "32-bit, not ELF"
        );
        put(&d, "/usr/lib/evil/libc.so.6", &elf(2));
        assert_eq!(
            next_start_differs(d.path(), &m, exe, start, 1),
            [LoaderChange::NewDir {
                dir: "/usr/lib/evil".into(),
                libs: vec!["libc.so.6".into()],
            }]
        );

        // 4. a library the binary does not link (libm is not mapped) is not
        //    judged; a deleted mapping whose path holds another file is
        //    replaced
        let d = loader_tree();
        let m = maps(&d);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let start = std::time::SystemTime::now();
        std::fs::remove_file(d.path().join("lib/x86_64-linux-gnu/libm.so.6")).unwrap();
        assert_eq!(next_start_differs(d.path(), &m, exe, start, 1), []);
        let deleted = m.replace(
            "/lib/x86_64-linux-gnu/libc.so.6\n",
            "/lib/x86_64-linux-gnu/libc.so.6 (deleted)\n",
        );
        std::fs::remove_file(d.path().join("lib/x86_64-linux-gnu/libc.so.6")).unwrap();
        put(&d, "/lib/x86_64-linux-gnu/libc.so.6", b"other");
        let ch = next_start_differs(d.path(), &deleted, exe, start, 1);
        assert!(
            ch.contains(&LoaderChange::Replaced {
                path: "/lib/x86_64-linux-gnu/libc.so.6".into(),
                packaged: false
            }),
            "{ch:?}"
        );
        let at = |path: &str| Mapping {
            path: path.into(),
            deleted: false,
            dev: 1,
            ino: 2,
        };
        let libgcc = [at("/usr/lib64/libgcc_s-11-20240719.so.1")];
        assert_eq!(mapped_as(&libgcc, "libgcc_s.so.1").len(), 1);
        assert_eq!(
            mapped_as(&[at("/usr/lib64/libc-2.17.so")], "libc.so.6").len(),
            1
        );
        assert!(mapped_as(&[at("/usr/lib64/libcrypt.so.2")], "libc.so.6").is_empty());
        let em = executable_mappings(&deleted);
        assert!(
            em.iter()
                .any(|m| m.deleted && m.path.ends_with("/libc.so.6")),
            "{em:?}"
        );
    }
}

/// The review of #666: each of its findings a named regression test.
#[cfg(test)]
mod review_666 {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn put(root: &Path, path: &str, bytes: &[u8]) {
        let p = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    /// A new-format cache of one x86-64 entry `k` -> `v`, after `prefix`.
    fn cache(prefix: &[u8], k: &str, v: &str) -> Vec<u8> {
        let strings_at = CACHE_HEADER + CACHE_ENTRY;
        let mut s = Vec::new();
        let ko = strings_at as u32;
        s.extend_from_slice(k.as_bytes());
        s.push(0);
        let vo = (strings_at + s.len()) as u32;
        s.extend_from_slice(v.as_bytes());
        s.push(0);
        let mut b = prefix.to_vec();
        b.extend_from_slice(CACHE_MAGIC);
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&(s.len() as u32).to_le_bytes());
        b.extend_from_slice(&[2, 0, 0, 0]);
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(&FLAGS_X8664.to_le_bytes());
        b.extend_from_slice(&ko.to_le_bytes());
        b.extend_from_slice(&vo.to_le_bytes());
        b.extend_from_slice(&[0u8; 12]);
        b.extend(s);
        b
    }

    fn verdict(root: &Path) -> Verdict {
        judge_in(root, Path::new(PRELOAD_PATH))
    }

    /// A `..` after a symbolic link is taken where the
    /// kernel takes it (merged /usr: `/lib -> usr/lib`, `/lib/../x.so` is
    /// `/usr/x.so`), never by its text (`/x.so`).
    #[test]
    fn a_dotdot_is_taken_after_the_links_before_it() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::create_dir_all(r.join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("usr/lib", r.join("lib")).unwrap();
        put(r, "/usr/x.so", b"");
        put(r, PRELOAD_PATH, b"/lib/../x.so\n");
        assert!(
            std::fs::metadata(r.join("lib/../x.so")).is_ok(),
            "the kernel finds it"
        );
        assert_eq!(verdict(r), Verdict::Loads(vec!["/lib/../x.so".into()]));
        // the text's /x.so is not what loads
        put(r, "/x.so", b"");
        assert_eq!(file_id(r, "/lib/../x.so"), file_id(r, "/usr/x.so"));
        assert_ne!(file_id(r, "/lib/../x.so"), file_id(r, "/x.so"));
        // an include's `..` the same way
        put(r, "/usr/conf/b.conf", b"/opt/b\n");
        put(r, LD_CONF, b"include /lib/../conf/*.conf\n");
        assert_eq!(conf_in(r).dirs, ["/opt/b"]);
    }

    /// A bare name in a default directory's glibc-hwcaps
    /// subdirectory (searched by glibc >= 2.33 before the directory, no
    /// cache entry needed) loads.
    #[test]
    fn a_bare_name_in_a_default_directory_s_hwcaps_loads() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(
            r,
            "/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v2/libnnrev.so",
            b"",
        );
        put(r, PRELOAD_PATH, b"libnnrev.so\n");
        assert_eq!(
            verdict(r),
            Verdict::Loads(vec![
                "/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v2/libnnrev.so".into()
            ])
        );
    }

    /// A cache the loader reads whole but the judge cannot
    /// (past [`LD_CACHE_MAX`], not a cache) is no "no cache": not judged.
    #[test]
    fn a_cache_the_judge_cannot_read_is_never_no_cache() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "/opt/q/libnnrev.so", b"");
        put(r, PRELOAD_PATH, b"libnnrev.so\n");
        let mut c = cache(&[], "libnnrev.so", "/opt/q/libnnrev.so");
        put(r, LD_CACHE, &c);
        assert!(
            matches!(verdict(r), Verdict::Loads(_)),
            "control: {:?}",
            verdict(r)
        );
        c.resize((LD_CACHE_MAX + 1) as usize, 0);
        put(r, LD_CACHE, &c);
        assert!(
            matches!(&verdict(r), Verdict::Unjudged(w) if w.contains(LD_CACHE)),
            "padded cache: {:?}",
            verdict(r)
        );
        put(r, LD_CACHE, b"not a cache");
        assert!(
            matches!(verdict(r), Verdict::Unjudged(_)),
            "{:?}",
            verdict(r)
        );
        assert!(cache_in(r).is_err());
    }

    /// The new header is taken where glibc takes it —
    /// right after the old format's entries — never at a decoy magic
    /// inside them.
    #[test]
    fn the_cache_header_is_found_where_glibc_finds_it() {
        let mut prefix = OLD_CACHE_MAGIC.to_vec();
        prefix.push(0);
        prefix.extend_from_slice(&2u32.to_le_bytes()); // 2 old entries = 24 bytes
        prefix.extend_from_slice(CACHE_MAGIC); // 20 bytes of them
        prefix.extend_from_slice(&0u32.to_le_bytes()); // the decoy's nlibs
        assert_eq!(prefix.len(), 40);
        let b = cache(&prefix, "libnnrev.so", "/opt/q/libnnrev.so");
        assert_eq!(
            cache_entries(&b).unwrap(),
            vec![("libnnrev.so".to_string(), "/opt/q/libnnrev.so".to_string())]
        );
        // old entries not aligned: the header after the padding to 8
        let mut odd = OLD_CACHE_MAGIC.to_vec();
        odd.push(0);
        odd.extend_from_slice(&1u32.to_le_bytes());
        odd.extend_from_slice(&[0u8; 12 + 4]);
        assert_eq!(odd.len(), 32);
        assert_eq!(
            cache_entries(&cache(&odd, "a.so", "/a.so")).unwrap().len(),
            1
        );
        // no new header where glibc looks: none read (never one found later)
        let mut late = OLD_CACHE_MAGIC.to_vec();
        late.push(0);
        late.extend_from_slice(&0u32.to_le_bytes());
        late.extend_from_slice(&[0u8; 8]);
        assert!(cache_entries(&cache(&late, "a.so", "/a.so")).is_err());
        assert!(cache_entries(&cache(b"x", "a.so", "/a.so")).is_err());
    }

    /// `$ORIGIN` (the directory of each program that
    /// starts) is not judged, never inert.
    #[test]
    fn an_origin_name_is_not_judged_never_inert() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "/usr/local/bin/libnnrev.so", b"");
        for list in [&b"$ORIGIN/libnnrev.so\n"[..], b"${ORIGIN}/libnnrev.so\n"] {
            put(r, PRELOAD_PATH, list);
            assert!(
                matches!(&verdict(r), Verdict::Unjudged(w) if w.contains("ORIGIN")),
                "{:?}",
                verdict(r)
            );
        }
        // a name that is not UTF-8: not judged either
        put(r, PRELOAD_PATH, b"/opt/q/lib\xffx.so\n");
        assert!(
            matches!(verdict(r), Verdict::Unjudged(_)),
            "{:?}",
            verdict(r)
        );
    }

    /// A form feed is part of a name (glibc splits on
    /// `": \t\n"` only); the list read as a C string up to its first NUL,
    /// its last unterminated name on its own.
    #[test]
    fn a_preload_name_is_split_as_glibc_splits_it() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "/opt/q/lib\x0cnnrev.so", b"");
        put(r, PRELOAD_PATH, b"/opt/q/lib\x0cnnrev.so\n");
        assert_eq!(
            verdict(r),
            Verdict::Loads(vec!["/opt/q/lib\x0cnnrev.so".into()])
        );
        let names = |t: &[u8]| preload_names_raw(t);
        assert_eq!(names(b"a\x0bb\rc:d"), [&b"a\x0bb\rc"[..], b"d"]);
        assert_eq!(names(b"/a.so\0junk\n/b.so"), [&b"/a.so"[..], b"/b.so"]);
        assert_eq!(names(b"/a.so\n/b\0c.so"), [&b"/a.so"[..], b"/b"]);
        assert_eq!(names(b"\0/evil.so"), Vec::<Vec<u8>>::new());
        assert_eq!(names(b"/a.so # x\n#y\n/b.so:"), [&b"/a.so"[..], b"/b.so"]);
    }

    /// The interpreter's `PT_INTERP` link retargeted to
    /// another file differs from what runs (maps shows the link's target,
    /// unchanged).
    #[test]
    fn a_retargeted_interpreter_link_differs_from_what_runs() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "/usr/local/bin/northnarrow-agent", b"bin");
        put(r, "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", b"real");
        std::fs::create_dir_all(r.join("lib64")).unwrap();
        let link = r.join("lib64/ld-linux-x86-64.so.2");
        std::os::unix::fs::symlink("../usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", &link)
            .unwrap();
        let line = |p: &str| {
            let m = std::fs::metadata(r.join(p.trim_start_matches('/'))).unwrap();
            format!(
                "7f0000000000-7f0000001000 r-xp 00000000 {:02x}:{:02x} {} {p}\n",
                libc::major(m.dev()),
                libc::minor(m.dev()),
                m.ino()
            )
        };
        let maps = line("/usr/local/bin/northnarrow-agent")
            + &line("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2");
        std::thread::sleep(std::time::Duration::from_millis(20));
        let start = std::time::SystemTime::now();
        let exe = "/usr/local/bin/northnarrow-agent";
        assert_eq!(next_start_differs(r, &maps, exe, start, 1), []);
        put(r, "/usr/lib/ld-linux-x86-64.so.2", b"other");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("../usr/lib/ld-linux-x86-64.so.2", &link).unwrap();
        let ch = next_start_differs(r, &maps, exe, start, 1);
        assert_eq!(
            ch,
            [LoaderChange::Resolves {
                lib: "ld-linux-x86-64.so.2".into(),
                before: vec!["/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".into()],
                now: vec!["/usr/lib/ld-linux-x86-64.so.2".into()],
            }]
        );
        assert!(ch[0].degrades());
        std::fs::remove_file(&link).unwrap();
        let gone = next_start_differs(r, &maps, exe, start, 1);
        assert!(
            matches!(&gone[..], [LoaderChange::Resolves { now, .. }] if now.is_empty()),
            "{gone:?}"
        );
    }

    /// This process's mount table with the mount at `point` shown as a
    /// FUSE one (never asked).
    fn refusing(point: &str) -> Mounts {
        let mi = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let text: String = mi
            .lines()
            .map(|l| {
                if l.split(' ').nth(4) == Some(point) {
                    let (a, b) = l.split_once(" - ").unwrap();
                    let rest = b.split_once(' ').map_or("", |x| x.1);
                    format!("{a} - fuse.nnstall {rest}\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        let mut m = Mounts::of(&text);
        m.reread = true;
        m
    }

    /// Lot 2.7 (the re-check of #666): an entry is taken as `lstat`
    /// takes it, every step judged — one whose own mount is not asked
    /// (`/proc` under `/`, shown as a FUSE one) is refused, its directory
    /// asked; a symbolic link is the link; only a regular file is read
    /// (a FIFO never opened), bounded; a configuration file below a mount
    /// not asked is not judged.
    #[test]
    fn an_entry_is_taken_as_lstat_takes_it_through_the_judged_walk() {
        let proc_ = std::ffi::OsStr::new("proc");
        let e = entry_walked(Path::new("/"), "/", proc_).unwrap();
        assert!(e.meta.is_dir());
        let t = std::time::Instant::now();
        let r = entry_walked_with(Path::new("/"), "/", proc_, &mut refusing("/proc"));
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        let e = r.unwrap_err();
        assert!(refused(&e) && e.to_string().contains("not verified"), "{e}");
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "/a/f", b"twelve bytes");
        std::os::unix::fs::symlink("f", r.join("a/l")).unwrap();
        let fifo = std::ffi::CString::new(r.join("a/p").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path and a mode.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let at = |n: &str| entry_walked(r, "/a", std::ffi::OsStr::new(n));
        let l = at("l").unwrap();
        assert!(l.meta.file_type().is_symlink());
        assert!(read_entry(&l, 64).is_err());
        assert!(read_entry(&at("p").unwrap(), 64).is_err());
        let f = at("f").unwrap();
        assert_eq!(read_entry(&f, 12).unwrap(), b"twelve bytes");
        assert!(read_entry(&f, 11).is_err());
        assert!(walked_absent(&at("none").unwrap_err()));
        assert!(at("..").is_err() && at("a/f").is_err());
        assert_eq!(
            resolved_walked(r, "/a/l", &mut Mounts::read().unwrap()).unwrap(),
            "/a/f"
        );
        assert_eq!(
            resolved_walked(r, "/a/..", &mut Mounts::read().unwrap()).unwrap(),
            "/"
        );
        // a file where a directory should be
        let e = entry_walked(r, "/a/f", std::ffi::OsStr::new("x")).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOTDIR), "{e}");
        match config_walked_with(Path::new("/proc/self/status"), &mut refusing("/proc")) {
            crate::config_read::Config::Unjudgeable(why) => {
                assert!(why.starts_with(NOT_ASKED), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// An `include` whose directory is on a file system not
    /// asked (a FUSE daemon that never answers, an automount) is never
    /// listed — `conf_in` answers at once, the directory unread (not
    /// judged), never "no such configuration".
    #[test]
    fn an_include_directory_on_a_file_system_not_asked_is_never_listed() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::create_dir_all(r.join("etc")).unwrap();
        std::os::unix::fs::symlink("/proc/self", r.join("etc/ld.so.conf.d")).unwrap();
        put(r, LD_CONF, b"include /etc/ld.so.conf.d/*\n/opt/x\n");
        let mut m = refusing("/proc");
        let t = std::time::Instant::now();
        let c = conf_with(r, &mut m);
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(c.dirs, ["/opt/x"]);
        assert!(
            c.unread
                .iter()
                .any(|u| u.starts_with("/etc/ld.so.conf.d:") && u.contains("not verified")),
            "{c:?}"
        );
        // and a cache there: not judged
        std::fs::remove_file(r.join("etc/ld.so.conf.d")).unwrap();
        std::os::unix::fs::symlink("/proc/self/environ", r.join("etc/ld.so.cache")).unwrap();
        assert!(cache_with(r, &mut refusing("/proc")).is_err());
    }

    /// With a real FUSE daemon that answers INIT and nothing else:
    /// `conf_in` below `NN_STALL_FUSE_ROOT` (whose `etc/ld.so.conf.d` is
    /// such a mount) answers within 5 s. A no-op without the variable.
    #[test]
    fn an_include_on_a_stalled_fuse_never_blocks_the_judge() {
        let Ok(root) = std::env::var("NN_STALL_FUSE_ROOT") else {
            return;
        };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(conf_in(Path::new(&root)));
        });
        let c = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("conf_in blocked on the include's FUSE directory");
        assert!(c.unread.iter().any(|u| u.contains("not verified")), "{c:?}");
    }

    /// A package transaction no longer silences the judgment until
    /// the agent restarts — a file replaced after the last transaction is
    /// judged, however many ran since the start; one replaced before the
    /// transaction's last write, or while one still runs, is excused.
    #[test]
    fn a_replacement_after_the_last_transaction_is_judged() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "/usr/local/bin/northnarrow-agent", b"bin");
        put(r, "/lib/x86_64-linux-gnu/libgcc_s.so.1", b"gcc");
        put(r, "/var/lib/dpkg/status", b"Package: libgcc-s1\n");
        let lib = "/lib/x86_64-linux-gnu/libgcc_s.so.1";
        let m = std::fs::metadata(r.join(lib.trim_start_matches('/'))).unwrap();
        let maps = format!(
            "7f0000000000-7f0000001000 r-xp 00000000 {:02x}:{:02x} {} {lib}\n",
            libc::major(m.dev()),
            libc::minor(m.dev()),
            m.ino()
        );
        let exe = "/usr/local/bin/northnarrow-agent";
        let now = std::time::SystemTime::now();
        let ago = |s: u64| now - std::time::Duration::from_secs(s);
        let start = ago(1200);
        let db_at = |t: std::time::SystemTime| {
            std::fs::File::options()
                .write(true)
                .open(r.join("var/lib/dpkg/status"))
                .unwrap()
                .set_modified(t)
                .unwrap();
        };
        // a transaction ran 10 minutes ago, after the start; the library
        // is replaced now
        db_at(ago(600));
        put(r, "/lib/x86_64-linux-gnu/x.new", b"trojan");
        std::fs::rename(
            r.join("lib/x86_64-linux-gnu/x.new"),
            r.join(lib.trim_start_matches('/')),
        )
        .unwrap();
        let replaced = |packaged| LoaderChange::Replaced {
            path: lib.into(),
            packaged,
        };
        let at = |t| next_start_differs_at(r, &maps, exe, start, 1, t);
        assert_eq!(at(now), [replaced(false)], "judged after the transaction");
        assert!(at(now)[0].degrades());
        // a transaction written after the replacement accounts for it
        db_at(now + std::time::Duration::from_secs(1));
        let later = now + std::time::Duration::from_secs(600);
        assert_eq!(at(later), [replaced(true)], "an upgrade");
        // a transaction written 30 s ago (still running): not judged yet
        db_at(ago(30));
        assert_eq!(at(now), [replaced(true)], "a transaction still running");
        // dpkg's journal directory counts as a write
        db_at(ago(3600));
        assert_eq!(at(now), [replaced(false)]);
        std::fs::create_dir_all(r.join("var/lib/dpkg/updates")).unwrap();
        assert_eq!(at(now), [replaced(true)], "a journal record now");
        assert_eq!(replaced(true).unexcused(), replaced(false));
    }

    /// The mutants of the fix round: no new header where glibc looks (a
    /// header without its magic there) is no cache; a configuration that
    /// cannot be read leaves a bare name not judged; the default
    /// directories' hwcaps are taken by the CPU's level; a symbolic link is
    /// told by the judged walk.
    #[test]
    fn the_judges_edges_hold() {
        let mut old = OLD_CACHE_MAGIC.to_vec();
        old.push(0);
        old.extend_from_slice(&0u32.to_le_bytes());
        let mut unmarked = cache(&[], "a.so", "/a.so");
        unmarked[..CACHE_MAGIC.len()].fill(0);
        old.extend(unmarked);
        assert!(cache_entries(&old).is_err());

        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, PRELOAD_PATH, b"libnnrev.so\n");
        let fifo = std::ffi::CString::new(
            r.join("etc/ld.so.conf")
                .into_os_string()
                .into_encoded_bytes(),
        )
        .unwrap();
        // SAFETY: a NUL-terminated path in the test's own tree.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(
            matches!(&verdict(r), Verdict::Unjudged(w) if w.contains(LD_CONF)),
            "{:?}",
            verdict(r)
        );

        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        let plain = "/lib/x86_64-linux-gnu/libgcc_s.so.1";
        let v3 = "/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/libgcc_s.so.1";
        put(r, "/usr/local/bin/northnarrow-agent", b"bin");
        put(r, plain, b"gcc");
        put(r, v3, b"gcc v3");
        let m = std::fs::metadata(r.join(plain.trim_start_matches('/'))).unwrap();
        let maps = format!(
            "7f0000000000-7f0000001000 r-xp 00000000 {:02x}:{:02x} {} {plain}\n",
            libc::major(m.dev()),
            libc::minor(m.dev()),
            m.ino()
        );
        let exe = "/usr/local/bin/northnarrow-agent";
        let start = std::time::SystemTime::now();
        assert_eq!(
            next_start_differs(r, &maps, exe, start, 2),
            [],
            "a CPU below v3"
        );
        assert_eq!(
            next_start_differs(r, &maps, exe, start, 3),
            [LoaderChange::Resolves {
                lib: "libgcc_s.so.1".into(),
                before: vec![plain.into()],
                now: vec![v3.into()],
            }]
        );

        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "/a/f", b"");
        std::os::unix::fs::symlink("f", r.join("a/l")).unwrap();
        std::os::unix::fs::symlink("a", r.join("b")).unwrap();
        assert!(is_link_walked(r, "/a/l").unwrap());
        assert!(is_link_walked(r, "/b").unwrap());
        assert!(!is_link_walked(r, "/a/f").unwrap());
        assert!(!is_link_walked(r, "/b/f").unwrap());
        assert!(!is_link_walked(r, "/a/none").unwrap());
    }

    /// A cache the judge cannot read is a record that the next
    /// start was not judged.
    #[test]
    fn an_unreadable_cache_is_an_unjudged_next_start() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "/usr/local/bin/northnarrow-agent", b"bin");
        put(r, LD_CACHE, b"not a cache");
        let exe = "/usr/local/bin/northnarrow-agent";
        let ch = next_start_differs(r, "", exe, std::time::SystemTime::now(), 1);
        assert!(
            matches!(&ch[..], [LoaderChange::Unjudged { what }] if what.starts_with(LD_CACHE)),
            "{ch:?}"
        );
        assert!(ch[0].degrades() && ch[0].detail().contains("unverifiable"));
    }
}
