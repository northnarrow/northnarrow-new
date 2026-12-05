//! Tappa 10.9 step 2 — what the kernel executed: the identity of
//! `bprm->file` as the LSM `bprm_check_security` program reads it
//! (`agent-ebpf/src/exec_lsm.rs`, design
//! `docs/design/TAPPA10_9_SENSOR_ATTACH_POINTS_DESIGN.md` §11).
//!
//! The path is rebuilt from the file's dentry, not from the string the
//! caller passed to `execve` (review 61): a relative path, a symlink,
//! `..` or `execveat` with a directory fd all give the file's own path.
//! It is relative to the exec'ing task's root when the walk reaches it
//! (`TASK_ROOT`: a container or a chroot keeps its own view), else to
//! the root of the file's filesystem, whose key userland maps to a mount
//! point.

/// Path slots of the walk, 32 bytes each (a name is cut at 31 bytes).
pub const EXE_PATH_SLOTS: usize = 16;
pub const EXE_PATH_SLOT_LEN: usize = 32;
/// Slots for the levels nearest the file; the remaining ones keep the
/// last levels walked (nearest the root) in rotation, so a deep path
/// still shows its top (`/tmp/a/…/x`).
pub const EXE_PATH_LEAF_SLOTS: usize = 12;
/// Levels walked at most; past them the root is not reached.
pub const EXE_WALK_DEPTH: usize = 64;

/// Slot of path level `level` (0 = the file itself).
pub const fn exe_path_slot(level: usize) -> usize {
    if level < EXE_PATH_LEAF_SLOTS {
        level
    } else {
        EXE_PATH_LEAF_SLOTS + (level & (EXE_PATH_SLOTS - EXE_PATH_LEAF_SLOTS - 1))
    }
}

/// `ExeIdentityRaw::flags`.
pub mod exe_flags {
    /// Filled by the LSM program (zero in tracepoint mode).
    pub const KNOWN: u32 = 1 << 0;
    /// On a tmpfs or hugetlbfs superblock.
    pub const TMPFS: u32 = 1 << 1;
    /// A `memfd_create` file (`memfd:` dentry name).
    pub const MEMFD: u32 = 1 << 2;
    /// `i_nlink == 0`: unlinked, or an `O_TMPFILE`.
    pub const DELETED: u32 = 1 << 3;
    /// The walk stopped at the exec'ing task's root: the path is the
    /// task's own view (container, chroot).
    pub const TASK_ROOT: u32 = 1 << 4;
    /// More levels than slots: the middle of the path is elided.
    pub const DEEP: u32 = 1 << 5;
    /// No root within `EXE_WALK_DEPTH` levels: the path is unknown.
    pub const UNRESOLVED: u32 = 1 << 6;
    /// Lot 347 (the review of #556, F1): with [`MEMFD`], on a tmpfs
    /// superblock, the memfd was sealed against writing, shrinking and
    /// growing when the LSM program read its shmem inode, at the exec: its
    /// bytes could not change since (the kernel never removes a seal). Set
    /// by the LSM program only — never in tracepoint mode, never by the
    /// exec pump — and only with both `shmem_inode_info` offsets resolved.
    pub const MEMFD_SEALED: u32 = 1 << 7;
    /// Lot 2.8j (the review of #690, F1/F2): the exec program read the
    /// environment of an exec of the dynamic loader (by its `comm`) whole,
    /// at `sched_process_exec` — before the loader's first instruction —
    /// within [`crate::loader_env`]'s bounds, its process not traced. Set
    /// by the eBPF exec program alone ([`crate::loader_env`]); in
    /// tracepoint mode too (the read needs no LSM).
    pub const LOADER_ENV_READ: u32 = 1 << 8;
    /// With [`LOADER_ENV_READ`]: `LD_TRACE_LOADED_OBJECTS` was set (any
    /// value): `ldd`'s trace mode.
    pub const LOADER_ENV_TRACE: u32 = 1 << 9;
    /// With [`LOADER_ENV_READ`]: an `LD_` variable not `ldd`'s own
    /// (`LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `LD_DEBUG`, …), a
    /// relocation asked (`LD_WARN` or `LD_BIND_NOW` with a value), or the
    /// process traced: no trace mode is taken
    /// ([`crate::loader_env::clean_trace`]).
    pub const LOADER_ENV_FOREIGN: u32 = 1 << 10;

    // Lot 310 (the review of #539): what the agent's exec pump adds in
    // userland, never the kernel programs (bits 16 and up).

    /// The identity (`dev`, `ino`, [`DELETED`], [`MEMFD`]) was read by the
    /// exec pump from `/proc/<pid>/exe` (tracepoint mode: no LSM identity).
    pub const PROC_EXE: u32 = 1 << 16;
    /// The executed file's directory is root's and writable by no one else:
    /// no user could have unlinked the image.
    pub const ROOT_DIR: u32 = 1 << 17;
    /// An interpreter whose environment loads the caller's code before the
    /// program it names (`PYTHONPATH`, `NODE_OPTIONS`, `PERL5OPT`,
    /// `PERL5LIB`, `RUBYOPT`, `RUBYLIB`, `BASH_ENV`, `ENV`).
    pub const ENV_LOADS: u32 = 1 << 18;
    /// An interpreter naming no program whose standard input is no
    /// terminal (`bash < file`, `curl … | sh`): its program is its input.
    pub const STDIN_PROGRAM: u32 = 1 << 19;
    /// Lot 316 (the re-check of #548): the environment of an exec of a
    /// system tool whose arguments `POSIXLY_CORRECT` reorders (systemctl,
    /// procps' `kill`) was read whole while the exec's process still ran
    /// (its start the exec's, its memory there after the read).
    pub const ENV_READ: u32 = 1 << 20;
    /// With [`ENV_READ`]: `POSIXLY_CORRECT` is set in that environment
    /// (any value, as glibc's `getenv` finds it): getopt reads no option
    /// after the first operand.
    pub const POSIXLY_CORRECT: u32 = 1 << 21;
    /// Lot 355: the executed file is a file of a user's program image — an
    /// AppImage's. It lies on a read-only FUSE filesystem the user mounted
    /// (on no other FUSE mount), executed by the process that had just
    /// executed the image file (the user's own regular file, outside the
    /// staging directories), with a daemon of that same image file (by
    /// device and inode) started since and serving; or on such a
    /// filesystem the pump already tied to its image, with that daemon
    /// still serving (`nn_linux::sensors::app_image`). The staging rules
    /// judge such an exec as the image's, not by its mount point under
    /// `/tmp`.
    pub const USER_IMAGE: u32 = 1 << 22;
    /// The review of #578 (P3): an exec of the dynamic loader whose
    /// environment, read whole while the exec's process still ran (its
    /// start the exec's, its memory there after the read), holds
    /// `LD_TRACE_LOADED_OBJECTS` (any value, as glibc's loader reads it:
    /// `ldd`'s): the loader lists its program and libraries, runs none of
    /// their code. Not read: not set, and the program is judged as run.
    /// Lot 2.8j (the review of #690): informational only — the rules take
    /// the trace mode from the kernel's read ([`LOADER_ENV_TRACE`]): a
    /// program the loader runs can write this environment before the pump
    /// reads it.
    pub const LOADER_LISTS: u32 = 1 << 23;
    /// The review of #578 (re-check 1, R1-1): an exec of the dynamic loader
    /// whose program the exec pump read — the file the loader maps (by the
    /// kernel's identity), its status unchanged since before the exec — and
    /// found naming no library for auditing (no `DT_AUDIT`, no
    /// `DT_DEPAUDIT` in its dynamic section), with its environment read
    /// whole while the process ran and holding no `LD_AUDIT`: glibc's
    /// loader, when it only lists the program, runs none of its code. Not
    /// read: neither this nor [`LOADER_AUDITS`], and nothing is claimed.
    pub const LOADER_NO_AUDIT: u32 = 1 << 24;
    /// The review of #578 (re-check 1, R1-1): an exec of the dynamic loader
    /// whose program, read as for [`LOADER_NO_AUDIT`], names a library for
    /// auditing (`DT_AUDIT` or `DT_DEPAUDIT`): glibc's loader loads it and
    /// runs its code (its constructors, `la_version`) in its list and trace
    /// modes too — the program's own code when it names itself.
    pub const LOADER_AUDITS: u32 = 1 << 25;
}

/// Lot 310: a device number as `stat(2)` reports it, in the kernel's
/// internal form (`MKDEV`: `major << 20 | minor`) the LSM programs read
/// from `s_dev` — glibc's `major()`/`minor()` decoding.
pub const fn kernel_dev(st_dev: u64) -> u64 {
    let major = ((st_dev >> 8) & 0xfff) | ((st_dev >> 32) & !0xfff);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    (major << 20) | minor
}

/// Lot 322: the key of a task's own entry in the exec guards' per-task
/// maps (`EXECPOL_ENV`, the exec sensor's and the mapping check's walks,
/// the BPF guard's path buffer): its thread id and its start time
/// (`task_struct.start_time`, ns since boot), so that a thread id the
/// kernel hands out again never finds an entry it did not make. Each such
/// entry is made, used and removed in one run of one program: a program
/// that runs with migration disabled but preemption enabled (LSM, on a
/// `full` or `lazy` preemption kernel) must not keep a per-CPU buffer
/// across its run, since another task's run on the same CPU may rewrite it.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct TaskKey {
    pub start_ns: u64,
    pub tid: u32,
    pub _pad: u32,
}

/// The executed file, as one binfmt pass of `bprm_check_security` saw
/// it. 552 bytes, no implicit padding.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct ExeIdentityRaw {
    /// `(dev, ino)` as `stat()` reports them (review 55).
    pub dev: u64,
    pub ino: u64,
    /// Key of the filesystem root the walk ended on (0 with `TASK_ROOT`).
    pub root_dev: u64,
    pub root_ino: u64,
    pub flags: u32,
    /// Path levels walked, the file itself included.
    pub levels: u16,
    /// binfmt pass: 0 = the file the caller named, 1+ = interpreters.
    pub pass: u8,
    pub _pad: u8,
    /// Level `l`'s name in slot [`exe_path_slot`]`(l)`, NUL-padded.
    pub path: [u8; EXE_PATH_SLOTS * EXE_PATH_SLOT_LEN],
}

impl ExeIdentityRaw {
    pub const fn zeroed() -> Self {
        Self {
            dev: 0,
            ino: 0,
            root_dev: 0,
            root_ino: 0,
            flags: 0,
            levels: 0,
            pass: 0,
            _pad: 0,
            path: [0u8; EXE_PATH_SLOTS * EXE_PATH_SLOT_LEN],
        }
    }
}

/// Marks a name that may have been cut (external audit EBPF-021).
pub const EXE_NAME_CUT_MARK: char = '…';

/// The path the record describes, relative to the task's root or to the
/// root of the file's filesystem (`/` + names, root first). Empty when
/// unknown. A deep path keeps its top and its file, with `…` between.
///
/// External audit EBPF-021: a name of `EXE_PATH_SLOT_LEN - 1` bytes may
/// have been cut (the kernel's string read keeps 31 bytes and the NUL, and
/// a longer name reads the same), so it ends in [`EXE_NAME_CUT_MARK`]: the
/// path then names no file exactly, as the file-open sensor's paths do
/// since lab PR 137. Before, the 31 bytes read as the whole name.
#[cfg(feature = "std")]
pub fn relative_path(raw: &ExeIdentityRaw) -> String {
    let levels = raw.levels as usize;
    if raw.flags & exe_flags::KNOWN == 0
        || raw.flags & exe_flags::UNRESOLVED != 0
        || levels == 0
        || levels > EXE_WALK_DEPTH
    {
        return String::new();
    }
    let name = |level: usize| -> String {
        let slot = exe_path_slot(level);
        let bytes = &raw.path[slot * EXE_PATH_SLOT_LEN..(slot + 1) * EXE_PATH_SLOT_LEN];
        let end = bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(bytes.len())
            .min(EXE_PATH_SLOT_LEN - 1);
        let name = String::from_utf8_lossy(&bytes[..end]).into_owned();
        if end == EXE_PATH_SLOT_LEN - 1 {
            format!("{name}{EXE_NAME_CUT_MARK}")
        } else {
            name
        }
    };
    let mut parts: Vec<String> = Vec::new();
    if levels <= EXE_PATH_SLOTS {
        parts.extend((0..levels).rev().map(name));
    } else {
        let top = EXE_PATH_SLOTS - EXE_PATH_LEAF_SLOTS;
        parts.extend((levels - top..levels).rev().map(name));
        parts.push("…".to_string());
        parts.extend((0..EXE_PATH_LEAF_SLOTS).rev().map(name));
    }
    let parts: Vec<&str> = parts
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && *s != "/")
        .collect();
    format!("/{}", parts.join("/"))
}

/// Lot 360 (the review of #568, Q1): the walk's name `name` (a name of
/// [`relative_path`]) is one the walk may have cut — its first
/// `EXE_PATH_SLOT_LEN - 1` bytes, then [`EXE_NAME_CUT_MARK`] — and those
/// bytes. A name of exactly 31 bytes reads the same as a longer one.
#[cfg(feature = "std")]
pub fn walk_name_cut(name: &str) -> Option<&str> {
    name.strip_suffix(EXE_NAME_CUT_MARK)
        .filter(|kept| kept.len() == EXE_PATH_SLOT_LEN - 1)
}

/// Lot 360 (the review of #568, Q1): the walk's path `walk` has a name the
/// walk may have cut ([`walk_name_cut`]): it names no file exactly.
#[cfg(feature = "std")]
pub fn walk_path_cut(walk: &str) -> bool {
    walk.split('/').any(|n| walk_name_cut(n).is_some())
}

/// Lot 360 (the review of #568, Q1): the walk's path `walk` (absolute,
/// [`relative_path`]'s form) may be the path `full` — the kernel's whole
/// view of a file, as a `/proc/<pid>/exe` link gives it (`d_path`) — name
/// by name: as many names; a name the walk may have cut
/// ([`walk_name_cut`]) is the start of `full`'s name there; any other name
/// is `full`'s name, byte for byte. A deep path's elision (`…` alone) and a
/// name cut inside a multibyte character (the walk's text replaced it) are
/// no cut name: they match nothing but themselves. Only a candidate: the
/// file's identity (device and inode) decides.
#[cfg(feature = "std")]
pub fn walk_may_name(walk: &str, full: &[u8]) -> bool {
    if !walk.starts_with('/') || full.first() != Some(&b'/') {
        return false;
    }
    let mut w = walk.split('/');
    let mut f = full.split(|&b| b == b'/');
    loop {
        match (w.next(), f.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) => {
                let same = match walk_name_cut(a) {
                    Some(kept) => b.starts_with(kept.as_bytes()),
                    None => a.as_bytes() == b,
                };
                if !same {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {

    /// Lot 310: stat's encoding back to the kernel's: `/dev/sda2` (8:2) is
    /// `0x802` in `st_dev`, `0x800002` in `s_dev`; a device-mapper root
    /// (253:1) `64769` and `265289729`; a minor past 255 too.
    #[test]
    fn kernel_dev_is_mkdev_of_stat_s_encoding() {
        assert_eq!(super::kernel_dev(0x802), 0x80_0002);
        assert_eq!(super::kernel_dev(64769), 265_289_729);
        // major 8, minor 257: new_encode_dev = 0x01 | 8 << 8 | 0x100 << 12
        assert_eq!(
            super::kernel_dev(0x1 | (8 << 8) | (0x100 << 12)),
            (8 << 20) | 257
        );
        assert_eq!(super::kernel_dev(0), 0);
        // an anonymous device (overlay, tmpfs: major 0)
        assert_eq!(super::kernel_dev(0x2d), 0x2d);
    }
    use super::*;

    /// Lot 322: the per-task key is 16 bytes with no implicit padding (it
    /// is hashed whole by the kernel).
    #[test]
    fn the_task_key_has_no_hidden_bytes() {
        assert_eq!(core::mem::size_of::<TaskKey>(), 16);
        assert_eq!(core::mem::offset_of!(TaskKey, tid), 8);
        assert_eq!(core::mem::offset_of!(TaskKey, _pad), 12);
    }

    fn raw_with(names: &[&str], flags: u32) -> ExeIdentityRaw {
        // names[0] is the file, the last one the root ("/").
        let mut r = ExeIdentityRaw::zeroed();
        r.flags = flags | exe_flags::KNOWN;
        r.levels = names.len() as u16;
        for (level, n) in names.iter().enumerate() {
            // as the kernel's string read does: the name and its NUL
            let slot = exe_path_slot(level);
            let at = slot * EXE_PATH_SLOT_LEN;
            r.path[at..at + EXE_PATH_SLOT_LEN].fill(0);
            r.path[at..at + n.len()].copy_from_slice(n.as_bytes());
        }
        r
    }

    #[test]
    fn layout_is_fixed() {
        assert_eq!(core::mem::size_of::<ExeIdentityRaw>(), 552);
        assert_eq!(core::mem::align_of::<ExeIdentityRaw>(), 8);
        assert_eq!(core::mem::offset_of!(ExeIdentityRaw, path), 40);
    }

    #[test]
    fn slots_cover_short_paths_one_to_one() {
        for level in 0..EXE_PATH_SLOTS {
            assert_eq!(exe_path_slot(level), level);
        }
        // deeper levels rotate over the last four slots
        assert_eq!(exe_path_slot(16), 12);
        assert_eq!(exe_path_slot(19), 15);
        assert_eq!(exe_path_slot(63), 15);
    }

    #[test]
    fn short_path_is_rebuilt_root_first() {
        let r = raw_with(&["payload", "tmp", "/"], 0);
        assert_eq!(relative_path(&r), "/tmp/payload");
    }

    #[test]
    fn deep_path_keeps_its_top_and_its_file() {
        // 20 levels: x, d18 … d1, tmp, "/"
        let mut names: Vec<String> = vec!["x".to_string()];
        names.extend((1..=17).rev().map(|i| format!("d{i}")));
        names.push("tmp".to_string());
        names.push("/".to_string());
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let r = raw_with(&refs, exe_flags::DEEP);
        let p = relative_path(&r);
        assert!(p.starts_with("/tmp/d1/d2/…/"), "{p}");
        assert!(p.ends_with("/x"), "{p}");
    }

    /// External audit EBPF-021: a 31-byte name may be the first 31 bytes
    /// of a longer one; it is marked, and a shorter one is not.
    #[test]
    fn a_full_length_name_is_marked_as_possibly_cut() {
        let long = "a-build-tool-with-a-long-name-v2"; // 32 bytes, read as 31
        let r = raw_with(&[&long[..31], "bin", "opt", "/"], 0);
        let p = relative_path(&r);
        assert_eq!(p, format!("/opt/bin/{}…", &long[..31]));
        assert!(p.ends_with(EXE_NAME_CUT_MARK));
        let r = raw_with(&["x", &long[..31], "/"], 0);
        assert_eq!(relative_path(&r), format!("/{}…/x", &long[..31]));
        let r = raw_with(&[&long[..30], "tmp", "/"], 0);
        assert_eq!(relative_path(&r), format!("/tmp/{}", &long[..30]));
        // a slot with no NUL at all (not what the kernel writes) reads as
        // 31 bytes and the mark
        let mut r = raw_with(&["x", "tmp", "/"], 0);
        r.path[..EXE_PATH_SLOT_LEN].fill(b'y');
        assert_eq!(relative_path(&r), format!("/tmp/{}…", "y".repeat(31)));
    }

    /// Lot 360 (the review of #568, Q1): a path the walk cut names the
    /// kernel's whole path name by name — a cut name its start, any other
    /// name equal, as many names — at 30, 31, 32 and 60 bytes, a directory's
    /// name too; and nothing else.
    #[test]
    fn a_cut_walk_path_names_the_whole_path_name_by_name() {
        let long = "Bitwarden-2025.1.1-x86_64.AppImage-and-more-padding-to-60-by";
        assert_eq!(long.len(), 60);
        let names = |n: usize| long[..n].to_string();
        for n in [30, 31, 32, 60] {
            let file = names(n);
            let r = raw_with(&[&file[..n.min(31)], "Apps", "u", "home", "/"], 0);
            let walk = relative_path(&r);
            assert_eq!(walk_path_cut(&walk), n >= 31, "{n}: {walk}");
            let full = format!("/home/u/Apps/{file}");
            assert!(walk_may_name(&walk, full.as_bytes()), "{n}: {walk}");
            // another file of the same start, cut or not
            let other = format!("/home/u/Apps/{}X", &file[..n.min(31)]);
            assert_eq!(walk_may_name(&walk, other.as_bytes()), n >= 31, "{n}");
            // another directory, one more or one fewer name
            for no in [
                format!("/home/al/Apps/{file}"),
                format!("/home/u/Apps/x/{file}"),
                format!("/home/u/{file}"),
                format!("/home/u/Apps/{}", &file[..30.min(n) - 1]),
                format!("home/u/Apps/{file}"),
            ] {
                assert!(!walk_may_name(&walk, no.as_bytes()), "{n}: {no}");
            }
        }
        // a directory's name of 40 bytes, the file's short
        let dir = "a-directory-of-forty-bytes-in-the-home-x";
        assert_eq!(dir.len(), 40);
        let r = raw_with(&["App.AppImage", &dir[..31], "u", "home", "/"], 0);
        let walk = relative_path(&r);
        assert!(walk_path_cut(&walk));
        assert!(walk_may_name(
            &walk,
            format!("/home/u/{dir}/App.AppImage").as_bytes()
        ));
        assert!(!walk_may_name(
            &walk,
            format!("/home/u/{dir}/App.AppImag").as_bytes()
        ));
        // an uncut path is the same bytes only
        assert!(walk_may_name("/usr/bin/bash", b"/usr/bin/bash"));
        assert!(!walk_may_name("/usr/bin/bash", b"/usr/bin/bas"));
        assert!(!walk_may_name("/usr/bin/bash", b"/tmp/stage2"));
        assert!(!walk_path_cut("/usr/bin/bash"));
        // the elision of a deep path, a mark after fewer bytes: no cut name
        assert!(!walk_may_name("/tmp/…/x", b"/tmp/a/b/x"));
        assert!(!walk_may_name("/tmp/abc…", b"/tmp/abcdef"));
        let thirty = "a".repeat(30);
        assert!(!walk_may_name(
            &format!("/tmp/{thirty}…"),
            format!("/tmp/{thirty}b").as_bytes()
        ));
        // one path a prefix of the other, and paths that are not absolute
        assert!(!walk_may_name("/usr/bin/bash", b"/usr/bin/bash/x"));
        assert!(!walk_may_name("/usr/bin/bash", b"/usr/bin"));
        assert!(!walk_may_name("usr/bin/bash", b"usr/bin/bash"));
        assert!(!walk_path_cut("/tmp/…/x"));
        // a name cut inside a multibyte character: the walk's text lost
        // its last bytes, it names nothing but itself
        let wide = format!("{}é-more", "a".repeat(30));
        let mut r = raw_with(&["x", "tmp", "/"], 0);
        r.path[..EXE_PATH_SLOT_LEN].fill(0);
        r.path[..31].copy_from_slice(&wide.as_bytes()[..31]);
        let walk = relative_path(&r);
        assert!(
            !walk_may_name(&walk, format!("/tmp/{wide}").as_bytes()),
            "{walk}"
        );
    }

    #[test]
    fn unknown_paths_are_empty() {
        assert_eq!(relative_path(&ExeIdentityRaw::zeroed()), "");
        let r = raw_with(&["x", "a"], exe_flags::UNRESOLVED);
        assert_eq!(relative_path(&r), "");
    }
}
