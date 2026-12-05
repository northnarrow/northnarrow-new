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
        let place = frozen_place_of(key, &frozen_paths(), &place_key, &is_link);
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
/// window's ring (`nn_model::FsProtectOperation::changes_a_file`); `None`
/// for any other event or record — a refusal of a process (its target a
/// tgid), a record that refuses nothing.
pub fn file_refusal(e: &Event) -> Option<(InodeKey, u64)> {
    match e {
        Event::WindowRecord {
            kind: WindowRecordKind::OutsiderRefused,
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
