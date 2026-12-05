//! Lot 2.8g (the review of #688, D): the names an outsider's refused
//! change of a file in the trusted-installer window's ring carries for its
//! reader — the frozen place its object is and the window's root — so that
//! the owner of the change (configuration management editing
//! `/etc/login.defs`, `/etc/pam.d/su`, `/etc/profile.d` during someone's
//! `unattended-upgrades` or `dnf-automatic` window) understands NN-L-AT-002's
//! record. Found by the window ring's pump before the record reaches the
//! bus: the decision thread reads nothing (`xtask/tests/decision_path_io.rs`).
//!
//! - **The place.** The record's key (`target_dev`, `detail`) is the
//!   kernel's key of what the freeze met: the frozen object itself, the
//!   frozen directory its walk met above the object, the directory that
//!   holds a frozen name (or the object an inode rule judged). It is looked
//!   for among the window's frozen paths
//!   (`nn_core::anti_tamper::trusted_installer::FROZEN`), each path's key
//!   read as the freeze plan reads it ([`place_key`]: its object opened
//!   `O_PATH`, its last link followed — nothing opened for reading, never a
//!   device — its identity from the kernel's cache, `statx` with
//!   `AT_STATX_DONT_SYNC`: no FUSE daemon or network server asked). Looked
//!   again at each record — an object a member put at a frozen path inside
//!   the window is found too — at most the list's distinct paths per
//!   record, the first that matches; the kernel budgets the records.
//! - **The root.** The window's slot (`FS_GRANT_V2[0]`) read from the
//!   loaded object's own map: its root's tgid and start while it holds the
//!   record's generation; the root's name (`comm`) read from
//!   `/proc/<tgid>/stat` only while the process of that tgid has the
//!   grant's start.
//!
//! - **A package manager's temporary** (lot 2.8g's third re-check, N1). A
//!   key found at no frozen path is looked for among the temporaries of the
//!   frozen names (`su.dpkg-new`, `runuser;6578abcd`: the kernel refuses an
//!   outsider's change of one as of the frozen name, signed with the
//!   temporary's own key): each frozen name's directory listed once, the
//!   names that are a temporary of one of its frozen names
//!   (`common::window_tree::temp_stem`) keyed as a frozen path is. Named
//!   `<frozen name> (through its package manager's temporary <name>)`; one
//!   renamed into place since is found at its frozen path.
//! - **A member's refusal** (N2): the window's record of a member's move
//!   into the frozen code refused (`member_refused`) is keyed by the place
//!   the file was put — the object there, else its directory — and named
//!   the same way.
//!
//! What is not found is left `None`: the rule then names the device
//! (major:minor) and the inode, and a root not read.

use std::os::fd::AsFd as _;
use std::path::Path;

use aya::maps::{Array, Map, MapData};
use common::wire::{FS_GRANT_V2_MAP_NAME, FsGrantV2, InodeKey};
use nn_model::{Event, WindowRecordKind, WindowRoot};

/// `FS_GRANT_V2[0]`, as bytes (the handover's reading of the slot).
type GrantBytes = [u8; std::mem::size_of::<FsGrantV2>()];

/// The window ring pump's namer ([`Self::name`]).
pub struct WindowNamer {
    /// The window's slot, by a descriptor of its own of the loaded object's
    /// map (`None`: no such map — the place is named all the same).
    grant: Option<Array<MapData, GrantBytes>>,
}

impl WindowNamer {
    /// The namer of the window ring of the loaded object `ebpf`.
    pub fn of_object(ebpf: &aya::Ebpf) -> Self {
        let grant = match ebpf.map(FS_GRANT_V2_MAP_NAME) {
            Some(Map::Array(d)) => d
                .fd()
                .as_fd()
                .try_clone_to_owned()
                .ok()
                .and_then(|fd| MapData::from_fd(fd).ok())
                .and_then(|d| Array::try_from(Map::Array(d)).ok()),
            _ => None,
        };
        Self { grant }
    }

    /// A namer with no window slot (the place only).
    pub fn without_slot() -> Self {
        Self { grant: None }
    }

    /// `e` named, when it is an outsider's refused change of a file
    /// ([`file_refusal`]): its frozen place on this host
    /// ([`frozen_place_of`] of the window's frozen paths) and the window's
    /// root ([`window_root_of`] of the slot). Any other event is left as
    /// it is.
    pub fn name(&self, e: &mut Event) {
        let Some((key, generation)) = file_refusal(e) else {
            return;
        };
        let place = place_of(
            key,
            &frozen_paths(),
            &frozen_name_dirs(),
            &place_key,
            &is_link,
            &list_names,
        );
        let root = self
            .slot()
            .and_then(|g| window_root_of(&g, generation, &proc_root));
        if let Event::WindowRecord {
            frozen_place,
            window_root,
            ..
        } = e
        {
            *frozen_place = place;
            *window_root = root;
        }
    }

    /// The window's slot as the kernel holds it now (`None`: unread).
    fn slot(&self) -> Option<FsGrantV2> {
        let bytes = self.grant.as_ref()?.get(&0, 0).ok()?;
        Some(bytemuck::pod_read_unaligned(&bytes))
    }
}

/// The key (the kernel's: its device's low 32 bits, its inode) and the
/// window's generation of an outsider's refused change of a file in the
/// window's ring (`nn_model::FsProtectOperation::changes_a_file`), or of a
/// member's move into the frozen code refused (lot 2.8g's third re-check,
/// N2: by the place it was put); `None` for any other event or record — a
/// refusal of a process (its target a tgid), a record that refuses
/// nothing.
pub fn file_refusal(e: &Event) -> Option<(InodeKey, u64)> {
    match e {
        Event::WindowRecord {
            kind: WindowRecordKind::OutsiderRefused | WindowRecordKind::MemberRefused,
            operation: Some(op),
            generation,
            detail,
            target_dev,
            ..
        } if op.changes_a_file() => Some((
            InodeKey {
                dev: u64::from(*target_dev),
                ino: *detail,
            },
            *generation,
        )),
        _ => None,
    }
}

/// The window's frozen paths, each once, in the list's order (`/usr/bin`
/// before `/bin`, its link on a merged-`/usr` host).
pub fn frozen_paths() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for (path, _) in nn_core::anti_tamper::trusted_installer::FROZEN {
        if !out.contains(path) {
            out.push(path);
        }
    }
    out
}

/// The first of `paths` whose key (`key_of`, the kernel's: [`place_key`])
/// is the record's `key` — its device compared on the low 32 bits the
/// record carries — and whose own last name is not a link (`is_link`:
/// `/usr/bin`, not `/usr/sbin` where that is a link to it, a merged `bin`);
/// a link's name only when no other path is the object. `None` when none
/// is, or for a key the kernel did not read (0:0).
pub fn frozen_place_of(
    key: InodeKey,
    paths: &[&str],
    key_of: &dyn Fn(&Path) -> Option<InodeKey>,
    is_link: &dyn Fn(&Path) -> bool,
) -> Option<String> {
    if key.dev == 0 && key.ino == 0 {
        return None;
    }
    let mut by_link: Option<&str> = None;
    for p in paths {
        let path = Path::new(p);
        if !key_of(path).is_some_and(|k| k.ino == key.ino && k.dev & 0xffff_ffff == key.dev) {
            continue;
        }
        if !is_link(path) {
            return Some((*p).to_string());
        }
        by_link.get_or_insert(p);
    }
    by_link.map(str::to_string)
}

/// The frozen place of the record's `key`: a frozen path that is the
/// object ([`frozen_place_of`]), else — lot 2.8g's third re-check (N1) — a
/// package manager's temporary of a frozen name that is
/// ([`temp_place_of`]: the frozen name, through the temporary). Lot 2.8i
/// (the re-check of #688, P3-1): a name that does not exist yet — a frozen
/// name's, or its package manager's temporary's, made, linked or renamed
/// to — is signed with its directory's key: a directory of the window's
/// frozen names is named with them ([`name_dir_place_of`]).
pub fn place_of(
    key: InodeKey,
    paths: &[&str],
    dirs: &[(&str, Vec<&str>)],
    key_of: &dyn Fn(&Path) -> Option<InodeKey>,
    is_link: &dyn Fn(&Path) -> bool,
    list: &dyn Fn(&Path) -> Vec<std::ffi::OsString>,
) -> Option<String> {
    let own = frozen_place_of(key, paths, key_of, is_link);
    match (own, name_dir_place_of(key, dirs, key_of)) {
        // a frozen directory that holds frozen names: either
        (Some(own), Some((_, names))) => Some(format!(
            "{own} (the directory itself, or a new name in it: {names})"
        )),
        (Some(own), None) => Some(own),
        (None, Some((dir, names))) => Some(format!("a new name in {dir}: {names}")),
        (None, None) => temp_place_of(key, dirs, list, key_of),
    }
}

/// The most frozen names of one directory a record lists
/// ([`name_dir_place_of`]).
const NAMES_LISTED: usize = 8;

/// Lot 2.8i (the re-check of #688, P3-1): the directory of the window's
/// frozen names (`dirs`, [`frozen_name_dirs`]) whose key (`key_of`, as
/// [`place_key`]; the device on the low 32 bits the record carries) is the
/// record's `key`, and the names that may be the one refused there — `the
/// frozen name <dir>/<name> or its package manager's temporary` for a
/// directory of one, else its first [`NAMES_LISTED`] names and their
/// count. `None` when no directory is, or for a key the kernel did not
/// read (0:0).
pub fn name_dir_place_of(
    key: InodeKey,
    dirs: &[(&str, Vec<&str>)],
    key_of: &dyn Fn(&Path) -> Option<InodeKey>,
) -> Option<(String, String)> {
    if key.dev == 0 && key.ino == 0 {
        return None;
    }
    let (dir, names) = dirs.iter().find(|(dir, names)| {
        !names.is_empty()
            && key_of(Path::new(dir))
                .is_some_and(|k| k.ino == key.ino && k.dev & 0xffff_ffff == key.dev)
    })?;
    let path = |n: &str| Path::new(dir).join(n).display().to_string();
    let text = match names.as_slice() {
        [one] => format!(
            "the frozen name {} or its package manager's temporary",
            path(one)
        ),
        many => {
            let shown: Vec<String> = many.iter().take(NAMES_LISTED).map(|n| path(n)).collect();
            let more = if many.len() > NAMES_LISTED {
                format!(", … ({} in all)", many.len())
            } else {
                String::new()
            };
            format!(
                "one of its frozen names ({}{more}) or its package manager's temporary",
                shown.join(", ")
            )
        }
    };
    Some(((*dir).to_string(), text))
}

/// Lot 2.8g's third re-check (N1): each directory of the window's frozen
/// names (`nn_core::anti_tamper::trusted_installer::frozen_names`) with the
/// names frozen in it, each directory once.
pub fn frozen_name_dirs() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut out: Vec<(&'static str, Vec<&'static str>)> = Vec::new();
    for (dir, name, _) in nn_core::anti_tamper::trusted_installer::frozen_names() {
        match out.iter_mut().find(|(d, _)| *d == dir) {
            Some((_, names)) => {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            None => out.push((dir, vec![name])),
        }
    }
    out
}

/// Lot 2.8g's third re-check (N1): the frozen name whose package manager's
/// temporary (`common::window_tree::temp_stem`: `su.dpkg-new`,
/// `runuser;6578abcd`) has the record's `key` — each directory of `dirs`
/// listed (`list`), its names that are a temporary of one of the names
/// frozen there keyed (`key_of`, as [`place_key`]) and compared, the
/// device on the low 32 bits the record carries — as
/// `<dir>/<name> (through its package manager's temporary <dir>/<temp>)`.
/// `None` when none is, or for a key the kernel did not read (0:0).
pub fn temp_place_of(
    key: InodeKey,
    dirs: &[(&str, Vec<&str>)],
    list: &dyn Fn(&Path) -> Vec<std::ffi::OsString>,
    key_of: &dyn Fn(&Path) -> Option<InodeKey>,
) -> Option<String> {
    use std::os::unix::ffi::OsStrExt as _;
    if key.dev == 0 && key.ino == 0 {
        return None;
    }
    for (dir, names) in dirs {
        for entry in list(Path::new(dir)) {
            let bytes = entry.as_bytes();
            let Some(stem) = common::window_tree::temp_stem(bytes) else {
                continue;
            };
            let Some(name) = names.iter().find(|n| n.as_bytes() == stem) else {
                continue;
            };
            let path = Path::new(dir).join(&entry);
            if key_of(&path).is_some_and(|k| k.ino == key.ino && k.dev & 0xffff_ffff == key.dev) {
                let frozen = Path::new(dir).join(name);
                return Some(format!(
                    "{} (through its package manager's temporary {})",
                    frozen.display(),
                    path.display()
                ));
            }
        }
    }
    None
}

/// The names in the directory `dir` (none when unreadable), read beneath
/// the views the agent anchored at its start (`kernel_roots::read_dir`).
fn list_names(dir: &Path) -> Vec<std::ffi::OsString> {
    antitamper_bpf::kernel_roots::read_dir(dir).unwrap_or_default()
}

/// Whether `path`'s own last name is a symbolic link (read without
/// following it; `false` when unreadable).
pub fn is_link(path: &Path) -> bool {
    antitamper_bpf::kernel_roots::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// `path`'s key as the kernel keys the object (the freeze plan's
/// `look_host`: its last link followed): opened `O_PATH` (no side effect,
/// never a device opened), its device (major << 20 | minor) and inode from
/// the kernel's cache. `None`: absent or unreadable.
pub fn place_key(path: &Path) -> Option<InodeKey> {
    let f = antitamper_bpf::kernel_roots::open(path, libc::O_PATH | libc::O_CLOEXEC).ok()?;
    let c = antitamper_bpf::kernel_roots::cached(&f).ok()?;
    Some(InodeKey {
        dev: c.dev,
        ino: c.ino,
    })
}

/// The root of the window `slot` holds, when it holds the record's
/// `generation` (a window closed or another opened since: `None`): its tgid
/// and start as the grant names them, its name when `read` (a process's
/// start and `comm`) finds that tgid with the grant's start.
pub fn window_root_of(
    slot: &FsGrantV2,
    generation: u64,
    read: &dyn Fn(u32) -> Option<(u64, String)>,
) -> Option<WindowRoot> {
    if generation == 0 || slot.generation != generation || slot.root_tgid == 0 {
        return None;
    }
    let comm = read(slot.root_tgid)
        .and_then(|(start, comm)| (start == slot.root_start_ticks).then_some(comm));
    Some(WindowRoot {
        tgid: slot.root_tgid,
        start_ticks: slot.root_start_ticks,
        comm,
    })
}

/// A process's start and `comm` (`/proc/<tgid>/stat`; `None`: gone or not
/// understood).
fn proc_root(tgid: u32) -> Option<(u64, String)> {
    let stat = crate::state_read::read_state(format!("/proc/{tgid}/stat")).ok()?;
    stat_start_and_comm(&stat)
}

/// `/proc/<pid>/stat`'s start (field 22) and `comm` (field 2: between the
/// first `(` and the last `)`, which it may itself hold).
fn stat_start_and_comm(stat: &str) -> Option<(u64, String)> {
    let (head, _) = stat.rsplit_once(')')?;
    let (_, comm) = head.split_once('(')?;
    let start = crate::response::proc_ref::stat_start_ticks(stat)?;
    Some((start, comm.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    /// Lot 2.8g (the review of #688, D, named): a directory standing for a
    /// frozen path is found by the key the kernel gives it — its device in
    /// the kernel's encoding (major << 20 | minor, not `stat`'s), its
    /// inode — and named; another inode on its device, the same inode on
    /// another device, a key the kernel did not read and a path that does
    /// not exist name nothing.
    #[test]
    fn a_frozen_place_is_found_by_the_kernel_s_key_and_an_unknown_key_is_not() {
        let tmp = tempfile::tempdir().unwrap();
        let frozen = tmp.path().join("login.defs.d");
        std::fs::create_dir(&frozen).unwrap();
        let other = tmp.path().join("profile.d");
        std::fs::create_dir(&other).unwrap();
        let gone = tmp.path().join("absent");
        let (frozen_s, other_s, gone_s) = (
            frozen.to_str().unwrap(),
            other.to_str().unwrap(),
            gone.to_str().unwrap(),
        );
        let m = std::fs::metadata(&frozen).unwrap();
        let key = place_key(&frozen).expect("its key");
        assert_eq!(
            key,
            InodeKey {
                dev: crate::anti_tamper::filesystem::stat_dev_to_kernel_dev(m.dev()),
                ino: m.ino(),
            }
        );
        // a link to it, listed first (`/usr/sbin` -> `bin`, a merged `bin`)
        let alias = tmp.path().join("alias");
        std::os::unix::fs::symlink(&frozen, &alias).unwrap();
        let alias_s = alias.to_str().unwrap();
        let paths = [gone_s, alias_s, other_s, frozen_s];
        // the record carries the device's low 32 bits
        let record = InodeKey {
            dev: key.dev & 0xffff_ffff,
            ino: key.ino,
        };
        assert_eq!(place_key(&alias), Some(key), "the link followed");
        assert_eq!(
            frozen_place_of(record, &paths, &place_key, &is_link).as_deref(),
            Some(frozen_s)
        );
        // the link's name only when nothing else is the object
        assert_eq!(
            frozen_place_of(record, &[other_s, alias_s], &place_key, &is_link).as_deref(),
            Some(alias_s)
        );
        // the other directory by its own key
        let o = place_key(&other).unwrap();
        assert_eq!(
            frozen_place_of(o, &paths, &place_key, &is_link).as_deref(),
            Some(other_s)
        );
        for unknown in [
            InodeKey {
                dev: record.dev,
                ino: record.ino + 1_000_003,
            },
            InodeKey {
                dev: record.dev ^ 1,
                ino: record.ino,
            },
            InodeKey { dev: 0, ino: 0 },
        ] {
            assert_eq!(
                frozen_place_of(unknown, &paths, &place_key, &is_link),
                None,
                "{unknown:?}"
            );
        }
        assert_eq!(place_key(&gone), None);
        // this host's own frozen places, by the list the window freezes
        for p in ["/etc", "/usr/bin"] {
            let k = place_key(Path::new(p)).expect(p);
            assert_eq!(
                frozen_place_of(k, &frozen_paths(), &place_key, &is_link).as_deref(),
                Some(p)
            );
        }
        // the window's own list: each path once, `/usr/bin` before `/bin`
        let list = frozen_paths();
        let at = |p: &str| list.iter().position(|q| *q == p).expect(p);
        assert!(at("/usr/bin") < at("/bin") && at("/usr/lib") < at("/lib"));
        assert_eq!(list.iter().filter(|p| **p == "/etc").count(), 1);
        assert!(list.contains(&"/etc/login.defs") && list.contains(&"/etc/pam.d/su"));
    }

    /// Lot 2.8g (the review of #688, D, named): an outsider's refused
    /// change of a file is named — its place found among the paths, the
    /// root of the window of its generation with the name of the process
    /// that has the grant's start; a root on another start is named without
    /// a name, a slot of another generation (the window closed, another
    /// opened) names no root, and a refusal of a process is left alone.
    #[test]
    fn an_outsider_s_file_refusal_is_named_and_a_process_refusal_is_not() {
        let raw = |op: u8, dev: u32, detail: u64| common::wire::WindowEventRaw {
            seq: 1,
            boot_ns: 1,
            generation: 7,
            start_ticks: 77,
            detail,
            tgid: 4242,
            cpu: 0,
            kind: common::wire::WINDOW_EVENT_OUTSIDER_REFUSED,
            class: common::wire::DENIAL_WINDOW_OUTSIDER,
            operation: op,
            _pad: 0,
            target_dev: dev,
        };
        let write = Event::from(&raw(common::wire::FS_OP_WRITE, 0x80_0001, 1234));
        assert_eq!(
            file_refusal(&write),
            Some((
                InodeKey {
                    dev: 0x80_0001,
                    ino: 1234
                },
                7
            ))
        );
        for op in [
            common::wire::FS_OP_SIGNAL,
            common::wire::FS_OP_PTRACE_READ,
            common::wire::FS_OP_CGROUP_MOVE,
        ] {
            assert_eq!(file_refusal(&Event::from(&raw(op, 9, 4242))), None, "{op}");
        }
        let close = common::wire::WindowEventRaw {
            kind: common::wire::WINDOW_EVENT_CLOSE,
            ..raw(common::wire::FS_OP_WRITE, 0x80_0001, 1234)
        };
        assert_eq!(file_refusal(&Event::from(&close)), None);

        let slot = FsGrantV2 {
            root_tgid: 812,
            root_start_ticks: 4711,
            generation: 7,
            ..Default::default()
        };
        let ours = |tgid: u32| (tgid == 812).then(|| (4711, "unattended-upgr".to_string()));
        assert_eq!(
            window_root_of(&slot, 7, &ours),
            Some(WindowRoot {
                tgid: 812,
                start_ticks: 4711,
                comm: Some("unattended-upgr".to_string()),
            })
        );
        let reused = |_: u32| Some((9999, "bash".to_string()));
        assert_eq!(
            window_root_of(&slot, 7, &reused),
            Some(WindowRoot {
                tgid: 812,
                start_ticks: 4711,
                comm: None,
            })
        );
        assert_eq!(window_root_of(&slot, 8, &ours), None);
        assert_eq!(window_root_of(&FsGrantV2::default(), 0, &ours), None);

        // the namer: a refusal of a process keeps no name
        let namer = WindowNamer::without_slot();
        let mut signal = Event::from(&raw(common::wire::FS_OP_SIGNAL, 9, 4242));
        namer.name(&mut signal);
        assert!(matches!(
            signal,
            Event::WindowRecord {
                frozen_place: None,
                window_root: None,
                ..
            }
        ));
        // a change of a file on no frozen place: none, the root unread
        let mut nowhere = Event::from(&raw(common::wire::FS_OP_WRITE, 0xfff_ffff, u64::MAX));
        namer.name(&mut nowhere);
        assert!(matches!(
            nowhere,
            Event::WindowRecord {
                frozen_place: None,
                window_root: None,
                ..
            }
        ));
    }

    /// Lot 2.8g's third re-check (N1, named): a refused change of a
    /// package manager's temporary of a frozen name (dpkg's `.dpkg-new`,
    /// rpm's `;<id>`), signed with the temporary's own key, is named with
    /// the frozen name and the temporary; a temporary of a name not frozen
    /// there, the frozen file itself, a key on another device and a key the
    /// kernel did not read name nothing; this host's own frozen names'
    /// directories are listed, each once.
    #[test]
    fn a_frozen_name_s_temporary_is_named_with_the_frozen_name() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_str().unwrap().to_string();
        for n in [
            "su",
            "su.dpkg-new",
            "runuser;6578abcd",
            "other.dpkg-new",
            "su.dpkg-old",
        ] {
            std::fs::write(tmp.path().join(n), n).unwrap();
        }
        let dirs = vec![(dir.as_str(), vec!["su", "runuser"])];
        let key = |n: &str| {
            let k = place_key(&tmp.path().join(n)).expect(n);
            InodeKey {
                dev: k.dev & 0xffff_ffff,
                ino: k.ino,
            }
        };
        let name = |k: InodeKey| temp_place_of(k, &dirs, &list_names, &place_key);
        assert_eq!(
            name(key("su.dpkg-new")),
            Some(format!(
                "{dir}/su (through its package manager's temporary {dir}/su.dpkg-new)"
            ))
        );
        assert_eq!(
            name(key("runuser;6578abcd")),
            Some(format!(
                "{dir}/runuser (through its package manager's temporary {dir}/runuser;6578abcd)"
            ))
        );
        for n in ["other.dpkg-new", "su.dpkg-old", "su"] {
            assert_eq!(name(key(n)), None, "{n}");
        }
        let k = key("su.dpkg-new");
        assert_eq!(
            name(InodeKey {
                dev: k.dev ^ 1,
                ino: k.ino
            }),
            None
        );
        assert_eq!(name(InodeKey { dev: 0, ino: 0 }), None);
        // the record's place: the frozen path that is the object, else the
        // frozen name through its temporary
        let su = format!("{dir}/su");
        let place =
            |k: InodeKey| place_of(k, &[su.as_str()], &dirs, &place_key, &is_link, &list_names);
        assert_eq!(place(key("su")), Some(su.clone()));
        assert_eq!(
            place(key("su.dpkg-new")),
            Some(format!(
                "{dir}/su (through its package manager's temporary {dir}/su.dpkg-new)"
            ))
        );
        assert_eq!(place(key("other.dpkg-new")), None);
        // dpkg's `.dpkg-tmp` is a second name of the frozen file itself: the
        // object is named by its frozen path, not through the temporary
        std::fs::hard_link(tmp.path().join("su"), tmp.path().join("su.dpkg-tmp")).unwrap();
        assert_eq!(place(key("su")), Some(su.clone()));
        // the window's own frozen names, by their directories
        let host = frozen_name_dirs();
        let at = |d: &str| host.iter().find(|(x, _)| *x == d).map(|(_, n)| n.clone());
        assert!(at("/etc/pam.d").is_some_and(|n| n.contains(&"su") && n.contains(&"other")));
        assert!(
            at("/etc").is_some_and(|n| n.contains(&"login.defs") && n.contains(&"nsswitch.conf"))
        );
        assert_eq!(host.iter().filter(|(d, _)| *d == "/etc").count(), 1);
    }

    /// Lot 2.8i (the re-check of #688, P3-1): a name refused that does not
    /// exist yet (a frozen name's, or its package manager's temporary's) is
    /// signed with its directory's key — named by the directory's frozen
    /// names, the one name where it holds one; a frozen directory that
    /// holds frozen names names both; a key of no such directory, or one
    /// the kernel did not read, names nothing more than before.
    #[test]
    fn a_name_not_there_yet_is_named_by_its_directory_s_frozen_names() {
        let tmp = tempfile::tempdir().unwrap();
        for d in ["one", "many", "self", "other", "eight"] {
            std::fs::create_dir(tmp.path().join(d)).unwrap();
        }
        let at = |d: &str| tmp.path().join(d).to_str().unwrap().to_string();
        let (one, many, own, other) = (at("one"), at("many"), at("self"), at("other"));
        let eight = at("eight");
        let names: Vec<String> = (0..10).map(|i| format!("n{i}")).collect();
        let dirs = vec![
            (one.as_str(), vec!["runuser"]),
            (
                many.as_str(),
                names.iter().map(String::as_str).collect::<Vec<_>>(),
            ),
            (own.as_str(), vec!["su", "login"]),
            (
                eight.as_str(),
                names[..8].iter().map(String::as_str).collect::<Vec<_>>(),
            ),
        ];
        let key = |p: &str| {
            let k = place_key(Path::new(p)).expect(p);
            InodeKey {
                dev: k.dev & 0xffff_ffff,
                ino: k.ino,
            }
        };
        let place =
            |k: InodeKey| place_of(k, &[own.as_str()], &dirs, &place_key, &is_link, &list_names);
        assert_eq!(
            place(key(&one)),
            Some(format!(
                "a new name in {one}: the frozen name {one}/runuser or its package manager's temporary"
            ))
        );
        let listed: Vec<String> = names[..8].iter().map(|n| format!("{many}/{n}")).collect();
        assert_eq!(
            place(key(&many)),
            Some(format!(
                "a new name in {many}: one of its frozen names ({}, … (10 in all)) or its package manager's temporary",
                listed.join(", ")
            ))
        );
        assert_eq!(
            place(key(&own)),
            Some(format!(
                "{own} (the directory itself, or a new name in it: one of its frozen names ({own}/su, {own}/login) or its package manager's temporary)"
            ))
        );
        // as many as are listed: all of them, no count
        let all8: Vec<String> = names[..8].iter().map(|n| format!("{eight}/{n}")).collect();
        assert_eq!(
            place(key(&eight)),
            Some(format!(
                "a new name in {eight}: one of its frozen names ({}) or its package manager's temporary",
                all8.join(", ")
            ))
        );
        assert_eq!(place(key(&other)), None);
        assert_eq!(place(InodeKey { dev: 0, ino: 0 }), None);
        let k = key(&one);
        assert_eq!(
            place(InodeKey {
                dev: k.dev ^ 1,
                ino: k.ino
            }),
            None
        );
        // a directory with no name listed is none
        let empty = vec![(one.as_str(), Vec::<&str>::new())];
        assert_eq!(name_dir_place_of(key(&one), &empty, &place_key), None);
    }

    /// Lot 2.8g's third re-check (N2, named): the window's record of a
    /// member's move refused is a file's refusal the namer names, by the
    /// place the file was put.
    #[test]
    fn a_member_s_refused_move_is_named_by_its_place() {
        let raw = common::wire::WindowEventRaw {
            seq: 1,
            boot_ns: 1,
            generation: 7,
            start_ticks: 77,
            detail: 1234,
            tgid: 4242,
            cpu: 0,
            kind: common::wire::WINDOW_EVENT_MEMBER_REFUSED,
            class: common::wire::DENIAL_WINDOW_KEPT,
            operation: common::wire::FS_OP_RENAME,
            _pad: 0,
            target_dev: 0x80_0001,
        };
        assert_eq!(
            file_refusal(&Event::from(&raw)),
            Some((
                InodeKey {
                    dev: 0x80_0001,
                    ino: 1234
                },
                7
            ))
        );
    }

    /// `/proc/<pid>/stat`'s `comm` may hold spaces and parentheses: the
    /// start is counted after the last `)`, the name between the first `(`
    /// and it.
    #[test]
    fn a_root_s_stat_gives_its_start_and_its_name() {
        let stat = "812 (unattended-upgr) S 1 812 812 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 \
                    4711 1 2 3";
        assert_eq!(
            stat_start_and_comm(stat),
            Some((4711, "unattended-upgr".to_string()))
        );
        let odd = "9 (a) b (c)) S 1 9 9 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 55 1 2 3";
        assert_eq!(stat_start_and_comm(odd), Some((55, "a) b (c)".to_string())));
        assert_eq!(stat_start_and_comm("garbage"), None);
        // this process's own, read from /proc
        let me = std::process::id();
        let (start, comm) = proc_root(me).expect("this process's stat");
        assert_eq!(
            Some(start),
            crate::response::proc_ref::proc_start_ticks(me),
            "{comm}"
        );
    }
}
