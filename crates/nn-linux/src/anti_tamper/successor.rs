//! Lot 2.4b: an upgrade's successors — the role binaries it staged.
//!
//! An upgrade keeps this agent's deny hooks pinned and enforcing until the
//! new agent has attached and verified its own (the handover:
//! `antitamper_bpf::handover_dir`). The new binaries are other inodes, and
//! the hooks take a process for the agent's or the watchdog's role by its
//! executable's inode (`OWN_EXE_INODES`, frozen at the registration): a new
//! agent they did not know would be a stranger to them — its early
//! registration, its loads and its pin lock refused. So, inside the signed
//! trusted-installer window, our installer (the window's root's own line:
//! [`installer_line`]) names the two staged binaries before it asks the
//! controlled stop. The agent opens each, reads its facts, its inode
//! generation and its SHA-256 through that one descriptor, holds the digest
//! to the tree's `MANIFEST.sha256` line for the role binary
//! ([`manifest_digest`]: the manifest the installer verified, the tree of
//! the script the window runs), and writes the descriptor's inode into
//! `SUCCESSOR_EXE_INODES` (by role, with its generation and the window's)
//! and marks it in the pinned `EXEC_MARKS` (`MARK_ROLE`: the inode hooks
//! keep it from writes, renames, truncation and links by anyone outside the
//! window): the hooks it leaves behind take them for the roles' successors.
//! One per role. The entry is void in the kernel once the window slot no
//! longer holds its window, and cleared here when the window closes
//! ([`retain_window`]); it dies with the predecessor set (the new agent's
//! release, or the rollback's restart of the old agent, which loads a fresh
//! set). Every refusal is signed, at most [`REFUSALS_PER_MINUTE`] a minute
//! (the rest counted, the count signed with the next one).

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aya::maps::{HashMap, MapData};
use parking_lot::Mutex;

use super::filesystem::{AyaInodeKey, stat_dev_to_kernel_dev};
use common::wire::{InodeKey, SuccessorEntry};

/// The eBPF object's map of the staged successors.
pub const SUCCESSOR_MAP_NAME: &str = "SUCCESSOR_EXE_INODES";

/// The roles, as `OWN_EXE_INODES` values them.
pub const ROLE_WATCHDOG: u8 = 1;
pub const ROLE_AGENT: u8 = 2;

/// The map's value, as aya reads it.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct PodSuccessor(pub SuccessorEntry);
// SAFETY: `SuccessorEntry` is `repr(C)`, `bytemuck::Pod` (no padding, every
// bit pattern valid).
unsafe impl aya::Pod for PodSuccessor {}

static MAP: OnceLock<Mutex<HashMap<MapData, AyaInodeKey, PodSuccessor>>> = OnceLock::new();

/// What was written: the window's generation and each successor.
static STAGED: Mutex<(u64, Vec<Successor>)> = Mutex::new((0, Vec::new()));

/// One staged successor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Successor {
    pub key: InodeKey,
    pub role: u8,
    pub path: PathBuf,
    /// The inode's `i_generation` (`FS_IOC_GETVERSION` on the descriptor).
    pub i_generation: u32,
    /// The SHA-256 read through the descriptor.
    pub sha256: [u8; 32],
}

/// The most refusals signed in a minute ([`RefusalBudget`]).
pub const REFUSALS_PER_MINUTE: u32 = 8;

/// Lot 2.4b: the successors' refusals, signed at most
/// [`REFUSALS_PER_MINUTE`] a minute — a flood of requests never floods the
/// signed log, and is never silent: the refusals not signed are counted,
/// and the count is signed with the next refusal that is.
#[derive(Debug, Default)]
pub struct RefusalBudget {
    minute_start: Option<std::time::Instant>,
    signed: u32,
    unsigned: u32,
}

impl RefusalBudget {
    /// `Some(n)`: sign this refusal, with the `n` refusals not signed
    /// before it; `None`: count it, unsigned.
    pub fn admit(&mut self, now: std::time::Instant) -> Option<u32> {
        let fresh = match self.minute_start {
            Some(t) => now.duration_since(t) >= std::time::Duration::from_secs(60),
            None => true,
        };
        if fresh {
            self.minute_start = Some(now);
            self.signed = 0;
        }
        if self.signed < REFUSALS_PER_MINUTE {
            self.signed += 1;
            Some(std::mem::take(&mut self.unsigned))
        } else {
            self.unsigned += 1;
            None
        }
    }
}

/// The agent's budget for the successors' refusals.
pub static REFUSALS: Mutex<RefusalBudget> = Mutex::new(RefusalBudget {
    minute_start: None,
    signed: 0,
    unsigned: 0,
});

/// Lot 2.4b: the digest `MANIFEST.sha256` (`text`, `sha256sum`'s lines)
/// gives the file named `name` — the one line whose relative path ends in
/// that name. No line, two lines, or a malformed digest: refused (a tree
/// whose manifest cannot name the binary cannot vouch for it).
pub fn manifest_digest(text: &str, name: &str) -> Result<[u8; 32], String> {
    let mut found: Option<[u8; 32]> = None;
    for line in text.lines() {
        let Some((hexd, path)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let path = path.trim_start().trim_start_matches('*');
        if !path.starts_with("./") || Path::new(path).file_name() != Some(name.as_ref()) {
            continue;
        }
        let mut d = [0u8; 32];
        hex::decode_to_slice(hexd, &mut d)
            .map_err(|_| format!("MANIFEST.sha256: the line for {path} has no SHA-256"))?;
        if found.replace(d).is_some() {
            return Err(format!("MANIFEST.sha256 names {name} twice"));
        }
    }
    found.ok_or_else(|| format!("MANIFEST.sha256 names no {name}"))
}

/// Lot 2.4b: the offset of `inode.i_generation` that the hooks read on
/// this kernel — resolved from its BTF at this start, like every runtime
/// offset ([`super::btf_revalidate`]), and armed in `BTF_OFFSETS` (the
/// hooks have no compiled fallback for it: `rt_armed`). Without it the
/// hooks could not tell the registered inode from a reused number, and
/// would take no successor: the handover is refused, said and signed, and
/// the installer takes the purge path.
pub fn generation_offset(
    r: Option<&super::btf_revalidate::ResolvedOffsets>,
) -> Result<u32, String> {
    use common::btf_offsets::{BTF_OFFSETS_ABSENT, slot::INODE_I_GENERATION_OFFSET};
    let r = r.ok_or_else(|| {
        "this kernel's BTF was not resolved at this start: inode.i_generation cannot be read \
         by the hooks (no handover: the purge path)"
            .to_string()
    })?;
    match r
        .values
        .iter()
        .find(|(s, _)| *s == INODE_I_GENERATION_OFFSET)
    {
        Some((_, v)) if *v != BTF_OFFSETS_ABSENT => Ok(*v),
        _ => Err(
            "this kernel's BTF has no inode.i_generation: the hooks cannot tell a \
                  registered inode from a reused number (no handover: the purge path)"
                .to_string(),
        ),
    }
}

/// `FS_IOC_GETVERSION` (`_IOR('v', 1, long)`): the inode's generation.
const FS_IOC_GETVERSION: libc::c_ulong = 0x8008_7601;

/// The inode generation of the open `file` (`Err`: its file system does not
/// give one — no handover then: a reused inode number could not be told).
fn inode_generation(file: &std::fs::File) -> std::io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut g: libc::c_int = 0;
    // SAFETY: `FS_IOC_GETVERSION` writes one `int` into `g`, which lives
    // for the call; the descriptor is open.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETVERSION as _, &mut g) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(g as u32)
}

/// Lot 2.4b: the successor `path` for `role`, opened once (no symbolic
/// link followed): its facts read from the descriptor, judged
/// ([`judge_facts`]) against `installed`'s, then its generation and its
/// SHA-256 read through the same descriptor, the digest held to `want`
/// (the manifest's). A file written in place after the check is the
/// registered inode's: the role mark set at once keeps everyone outside
/// the window from writing it.
pub fn verify_staged(
    role: u8,
    path: &Path,
    installed: &Path,
    want: &[u8; 32],
) -> Result<Successor, String> {
    use sha2::Digest;
    use std::io::Read;
    let what = role_name(role);
    let mut file = antitamper_bpf::kernel_roots::open(
        path,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )
    .map_err(|e| format!("{what} {}: {e}", path.display()))?;
    let m = file
        .metadata()
        .map_err(|e| format!("{what} {}: {e}", path.display()))?;
    let f = FileFacts {
        uid: m.uid(),
        mode: m.mode(),
        dev: m.dev(),
        ino: m.ino(),
        regular: m.file_type().is_file(),
    };
    let i = FileFacts::of(installed).map_err(|e| format!("{}: {e}", installed.display()))?;
    let mut s = judge_facts(role, path, installed, f, i)?;
    s.i_generation = inode_generation(&file).map_err(|e| {
        format!(
            "{what} {}: its file system gives no inode generation ({e}): a reused inode number \
             could not be told from it",
            path.display()
        )
    })?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{what} {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    s.sha256 = h.finalize().into();
    held_to_manifest(what, path, &s.sha256, want)?;
    Ok(s)
}

/// The digest read through the descriptor (`got`) held to the manifest's
/// (`want`): another one is not the tree's file.
fn held_to_manifest(
    what: &str,
    path: &Path,
    got: &[u8; 32],
    want: &[u8; 32],
) -> Result<(), String> {
    if got != want {
        return Err(format!(
            "{what} {} is not the tree's: its SHA-256 {} is not MANIFEST.sha256's {}",
            path.display(),
            hex::encode(got),
            hex::encode(want)
        ));
    }
    Ok(())
}

fn role_name(role: u8) -> &'static str {
    if role == ROLE_AGENT {
        "the agent's successor"
    } else {
        "the watchdog's successor"
    }
}

/// Lot 2.4b: whether `requester` is our installer's own request: the
/// process that asks is run by the script the window's root runs — for an
/// `install-script` root, the root itself (our packaged `install.sh`); for
/// a `window-run` root, the signed command the root started (the script's
/// shell, its direct child). A package manager's window names no
/// successors here (its handover is the package flow's). `hop` gives a
/// process's parent and start, `shell` whether it runs a system shell.
/// `Ok` the script's shell (its pid); `Err` why.
pub fn installer_line(
    requester: u32,
    (root_tgid, root_start): (u32, u64),
    root_kind: &str,
    hop: &dyn Fn(u32) -> Result<(u32, u64), String>,
    shell: &dyn Fn(u32) -> Result<bool, String>,
) -> Result<u32, String> {
    let (script, _) = hop(requester)?;
    let (above, script_start) = hop(script)?;
    let root_ok = match root_kind {
        "install-script" => script == root_tgid && script_start == root_start,
        "window-run" => above == root_tgid && hop(root_tgid)?.1 == root_start,
        other => {
            return Err(format!(
                "a {other} window names no upgrade's successors (only our installer's run does)"
            ));
        }
    };
    if !root_ok {
        return Err(format!(
            "the requester {requester} is not asked by the window's script (its parent {script} \
             is not the {root_kind} root {root_tgid}'s script)"
        ));
    }
    if !shell(script)? {
        return Err(format!(
            "the requester's parent {script} runs no system shell: not the installer's script"
        ));
    }
    Ok(script)
}

/// What a file looks like to the checks: owner, mode, device, inode,
/// regular (not a symbolic link).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFacts {
    pub uid: u32,
    pub mode: u32,
    pub dev: u64,
    pub ino: u64,
    pub regular: bool,
}

impl FileFacts {
    /// The facts of `path`, a symbolic link not followed.
    pub fn of(path: &Path) -> std::io::Result<FileFacts> {
        let m = antitamper_bpf::kernel_roots::symlink_metadata(path)?;
        Ok(FileFacts {
            uid: m.uid(),
            mode: m.mode(),
            dev: m.dev(),
            ino: m.ino(),
            regular: m.file_type().is_file(),
        })
    }
}

/// The successor `path` may be for `role`, beside `installed` (the role's
/// binary as this agent runs it: the upgrade renames the staged file over
/// it, so it must be in the same directory and on the same device) —
/// `facts` read for each by `stat`. Pure: what is checked is tested once.
pub fn judge(
    role: u8,
    path: &Path,
    installed: &Path,
    stat: impl Fn(&Path) -> std::io::Result<FileFacts>,
) -> Result<Successor, String> {
    let what = role_name(role);
    shape(what, path, installed)?;
    let f = stat(path).map_err(|e| format!("{what} {}: {e}", path.display()))?;
    let i = stat(installed).map_err(|e| format!("{}: {e}", installed.display()))?;
    judge_facts(role, path, installed, f, i)
}

/// The path checks of [`judge`]: absolute, beside `installed`, not it.
fn shape(what: &str, path: &Path, installed: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("{what} {} is not an absolute path", path.display()));
    }
    if path.parent() != installed.parent() {
        return Err(format!(
            "{what} {} is not beside {} (the upgrade renames it over that file)",
            path.display(),
            installed.display()
        ));
    }
    if path == installed {
        return Err(format!(
            "{what} {} is the installed binary itself",
            path.display()
        ));
    }
    Ok(())
}

/// [`judge`] on facts already read (`f` the successor's, from its
/// descriptor; `i` the installed binary's).
pub fn judge_facts(
    role: u8,
    path: &Path,
    installed: &Path,
    f: FileFacts,
    i: FileFacts,
) -> Result<Successor, String> {
    let what = role_name(role);
    shape(what, path, installed)?;
    if !f.regular {
        return Err(format!("{what} {} is not a regular file", path.display()));
    }
    if f.uid != 0 || f.mode & 0o022 != 0 {
        return Err(format!(
            "{what} {} is not root's, or others may write it (uid {}, mode {:o})",
            path.display(),
            f.uid,
            f.mode & 0o7777
        ));
    }
    if f.dev != i.dev {
        return Err(format!(
            "{what} {} is on another file system than {}",
            path.display(),
            installed.display()
        ));
    }
    Ok(Successor {
        key: InodeKey {
            dev: stat_dev_to_kernel_dev(f.dev),
            ino: f.ino,
        },
        role,
        path: path.to_path_buf(),
        i_generation: 0,
        sha256: [0; 32],
    })
}

/// The map taken out of the loaded object (after its id was recorded for
/// the BPF guard: `BpfGuard::remember_loaded_maps`).
pub fn install_kernel_map(map: HashMap<MapData, AyaInodeKey, PodSuccessor>) {
    let _ = MAP.set(Mutex::new(map));
}

/// Write `successors` for the window `generation` (replacing any earlier
/// ones; one per role): into the kernel's map by role, with each inode's
/// generation and the window's, and marked in the pinned `EXEC_MARKS` of
/// `pin_root`. The successors written, or why not (nothing is left half
/// written: an entry written before a failure is removed again).
pub fn stage(
    pin_root: Option<&Path>,
    generation: u64,
    successors: Vec<Successor>,
) -> Result<usize, String> {
    if generation == 0 {
        return Err("no window named: no successor is staged".to_string());
    }
    for (i, s) in successors.iter().enumerate() {
        if successors[..i].iter().any(|o| o.role == s.role) {
            return Err(format!(
                "two successors for one role ({})",
                role_name(s.role)
            ));
        }
    }
    let lock = MAP
        .get()
        .ok_or_else(|| format!("{SUCCESSOR_MAP_NAME} is not held by this start"))?;
    clear();
    {
        let mut map = lock.lock();
        for s in &successors {
            let v = PodSuccessor(SuccessorEntry {
                role: u32::from(s.role),
                i_generation: s.i_generation,
                window_generation: generation,
            });
            if let Err(e) = map.insert(&AyaInodeKey(s.key), &v, 0) {
                for w in &successors {
                    let _ = map.remove(&AyaInodeKey(w.key));
                }
                return Err(format!("{SUCCESSOR_MAP_NAME}: {}: {e}", s.path.display()));
            }
        }
    }
    *STAGED.lock() = (generation, successors);
    if let Some(root) = pin_root {
        if let Err(e) = super::bpf_defense::mark_successors(root, &images()) {
            clear();
            return Err(format!("marking the successors: {e}"));
        }
    }
    Ok(STAGED.lock().1.len())
}

/// The successors staged now, as role images (what the role marks keep).
pub fn images() -> Vec<(InodeKey, &'static str)> {
    STAGED
        .lock()
        .1
        .iter()
        .map(|s| (s.key, "an upgrade's staged successor"))
        .collect()
}

/// The successors staged now.
pub fn staged() -> Vec<Successor> {
    STAGED.lock().1.clone()
}

/// Lot 2.4b: the successors kept only while the window they were named in
/// is the one open (`open`: its generation, `None` for none) — the
/// one-second ticker's. Cleared otherwise; true when it cleared some.
pub fn retain_window(open: Option<u64>) -> bool {
    let (g, n) = {
        let st = STAGED.lock();
        (st.0, st.1.len())
    };
    if n == 0 || open == Some(g) {
        return false;
    }
    clear();
    true
}

/// Forget the successors: removed from the kernel's map (their marks go
/// at the next refresh of the role marks, which no longer keeps them).
pub fn clear() {
    let gone: Vec<Successor> = std::mem::take(&mut STAGED.lock().1);
    STAGED.lock().0 = 0;
    if let Some(lock) = MAP.get() {
        let mut map = lock.lock();
        for s in gone {
            let _ = map.remove(&AyaInodeKey(s.key));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(uid: u32, mode: u32, dev: u64, ino: u64, regular: bool) -> FileFacts {
        FileFacts {
            uid,
            mode,
            dev,
            ino,
            regular,
        }
    }

    /// Named test (lot 2.4b): a successor is registered only where the
    /// hooks read `inode.i_generation` at the offset this kernel's BTF
    /// gave (armed at this start): no resolution, or a kernel whose BTF
    /// lacks the field, refuses the handover — never a compiled guess.
    #[test]
    fn no_successor_where_the_kernel_s_inode_generation_is_unresolved() {
        use super::super::btf_revalidate::ResolvedOffsets;
        use common::btf_offsets::{BTF_OFFSETS_ABSENT, slot::INODE_I_GENERATION_OFFSET};
        let with = |values: Vec<(u32, u32)>| ResolvedOffsets {
            values,
            drifted: Vec::new(),
            absent: Vec::new(),
            modules_not_loaded: Vec::new(),
            hook_args_checked: 0,
            optional_deny_hooks: Vec::new(),
            func_params: Vec::new(),
            cgroup_join_unavailable: None,
            read_id_drift: Vec::new(),
            prog_load_hook: false,
            forbidden_kfunc_ids: Box::new([None; common::bpf_prog_class::FORBIDDEN_KFUNCS.len()]),
            lockdown_bpf_write_user: None,
            kernel_read_lockdown: Box::new([None; common::wire::KERNEL_READ_LOCKDOWN.len()]),
        };
        let e = generation_offset(None).unwrap_err();
        assert!(
            e.contains("not resolved") && e.contains("purge path"),
            "{e}"
        );
        let absent = with(vec![(INODE_I_GENERATION_OFFSET, BTF_OFFSETS_ABSENT)]);
        let e = generation_offset(Some(&absent)).unwrap_err();
        assert!(e.contains("no inode.i_generation"), "{e}");
        let other_slot = with(vec![(INODE_I_GENERATION_OFFSET + 1, 592)]);
        assert!(generation_offset(Some(&other_slot)).is_err());
        let ok = with(vec![(1, 8), (INODE_I_GENERATION_OFFSET, 592)]);
        assert_eq!(generation_offset(Some(&ok)), Ok(592));
    }

    /// Named test (lot 2.4b): a staged successor is accepted only beside
    /// the installed binary, root's, not writable by others, a regular file
    /// on the same device — each refusal says why.
    #[test]
    fn a_successor_is_root_s_staged_file_beside_the_role_binary() {
        let installed = Path::new("/usr/local/bin/northnarrow-agent");
        let staged = Path::new("/usr/local/bin/northnarrow-agent.nn-new");
        let stat = |good: FileFacts| {
            move |p: &Path| {
                if p == installed {
                    Ok(facts(0, 0o100755, 2049, 10, true))
                } else {
                    Ok(good)
                }
            }
        };
        let ok = judge(
            ROLE_AGENT,
            staged,
            installed,
            stat(facts(0, 0o100755, 2049, 77, true)),
        )
        .unwrap();
        assert_eq!((ok.role, ok.key.ino), (ROLE_AGENT, 77));
        for (path, f, why) in [
            (
                Path::new("bin/x"),
                facts(0, 0o100755, 2049, 77, true),
                "not an absolute path",
            ),
            (
                Path::new("/tmp/northnarrow-agent.nn-new"),
                facts(0, 0o100755, 2049, 77, true),
                "not beside",
            ),
            (
                installed,
                facts(0, 0o100755, 2049, 10, true),
                "the installed binary itself",
            ),
            (
                staged,
                facts(0, 0o100755, 2049, 77, false),
                "not a regular file",
            ),
            (staged, facts(1000, 0o100755, 2049, 77, true), "not root's"),
            (staged, facts(0, 0o100775, 2049, 77, true), "not root's"),
            (staged, facts(0, 0o100757, 2049, 77, true), "not root's"),
            (
                staged,
                facts(0, 0o100755, 2050, 77, true),
                "another file system",
            ),
        ] {
            let e = judge(ROLE_AGENT, path, installed, stat(f)).unwrap_err();
            assert!(
                e.contains(why),
                "{path:?}: the refusal does not say {why:?}"
            );
        }
        let missing = |p: &Path| {
            if p == installed {
                Ok(facts(0, 0o100755, 2049, 10, true))
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            }
        };
        assert!(
            judge(ROLE_WATCHDOG, staged, installed, missing)
                .unwrap_err()
                .contains("watchdog")
        );
    }

    /// Named test (lot 2.4b): with no map held, nothing is staged and the
    /// refusal says so; the successors' images are the staged ones.
    #[test]
    fn a_staged_file_is_the_tree_s_only_by_the_manifest_s_digest() {
        let p = Path::new("/usr/local/bin/northnarrow-agent.nn-new");
        assert!(held_to_manifest("the agent", p, &[3; 32], &[3; 32]).is_ok());
        let e = held_to_manifest("the agent", p, &[3; 32], &[4; 32]).unwrap_err();
        assert!(
            e.contains("is not the tree's") && e.contains(&hex::encode([4u8; 32])),
            "{e}"
        );
    }

    /// Named test (lot 2.4b, the hardened design's item 3): the successors
    /// live only while the window they were named in is the one open — a
    /// window closed or another one opened clears them.
    #[test]
    fn the_successors_die_with_their_window() {
        if MAP.get().is_some() {
            return;
        }
        let s = Successor {
            key: InodeKey { dev: 1, ino: 3 },
            role: ROLE_WATCHDOG,
            path: PathBuf::from("/usr/local/bin/northnarrow-watchdog.nn-new"),
            i_generation: 9,
            sha256: [1; 32],
        };
        let _serial = STAGED_TEST.lock();
        *STAGED.lock() = (5, vec![s.clone()]);
        assert!(!retain_window(Some(5)), "its own window open: kept");
        assert_eq!(staged(), std::slice::from_ref(&s));
        assert!(retain_window(Some(6)), "another window: cleared");
        assert!(staged().is_empty());
        *STAGED.lock() = (5, vec![s]);
        assert!(retain_window(None), "no window: cleared");
        assert!(staged().is_empty() && images().is_empty());
    }

    /// The tests that write [`STAGED`] run one at a time.
    static STAGED_TEST: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[test]
    fn nothing_is_staged_without_the_kernel_map() {
        if MAP.get().is_some() {
            return;
        }
        let _serial = STAGED_TEST.lock();
        let s = Successor {
            key: InodeKey { dev: 1, ino: 2 },
            role: ROLE_AGENT,
            path: PathBuf::from("/usr/local/bin/northnarrow-agent.nn-new"),
            i_generation: 9,
            sha256: [1; 32],
        };
        assert!(
            stage(None, 1, vec![s.clone()])
                .unwrap_err()
                .contains("not held")
        );
        assert!(images().is_empty());
        assert!(staged().is_empty());
        assert!(!retain_window(None), "nothing staged, nothing cleared");
    }

    /// Named test (lot 2.4b, the hardened design's item 3): one successor
    /// per role, and only for a named window — refused before anything is
    /// written.
    #[test]
    fn one_successor_per_role_and_only_for_a_named_window() {
        let s = Successor {
            key: InodeKey { dev: 1, ino: 2 },
            role: ROLE_AGENT,
            path: PathBuf::from("/usr/local/bin/.northnarrow-agent.nn-new"),
            i_generation: 9,
            sha256: [1; 32],
        };
        let mut twin = s.clone();
        twin.key.ino = 3;
        let e = stage(None, 4, vec![s.clone(), twin]).unwrap_err();
        assert!(e.contains("two successors for one role"), "{e}");
        let e = stage(None, 0, vec![s]).unwrap_err();
        assert!(e.contains("no window named"), "{e}");
    }

    /// Named test (lot 2.4b, item 2): the digest is the manifest's one line
    /// for the binary's name — a missing, doubled or malformed line is
    /// refused, another file's line never taken.
    #[test]
    fn the_successor_s_digest_is_the_manifest_s_one_line_for_it() {
        let a = "ab".repeat(32);
        let b = "cd".repeat(32);
        let text = format!(
            "{a}  ./target/release/northnarrow-agent\n{b}  ./target/release/northnarrow-watchdog\n\
             {b}  ./target/release/northnarrow-agent-helper\n"
        );
        assert_eq!(
            manifest_digest(&text, "northnarrow-agent").unwrap(),
            [0xab; 32]
        );
        assert_eq!(
            manifest_digest(&text, "northnarrow-watchdog").unwrap(),
            [0xcd; 32]
        );
        let star = format!("{a} *./bin/northnarrow-agent\n");
        assert_eq!(
            manifest_digest(&star, "northnarrow-agent").unwrap(),
            [0xab; 32]
        );
        for (t, why) in [
            (
                format!("{a}  ./x/northnarrow-agent\n{b}  ./y/northnarrow-agent\n"),
                "twice",
            ),
            (
                format!("{b}  ./target/release/northnarrow-watchdog\n"),
                "names no",
            ),
            (format!("{a}  /abs/northnarrow-agent\n"), "names no"),
            (
                "zz  ./target/release/northnarrow-agent\n".to_string(),
                "no SHA-256",
            ),
        ] {
            let e = manifest_digest(&t, "northnarrow-agent").unwrap_err();
            assert!(e.contains(why), "{t}: {e}");
        }
    }

    /// Named test (lot 2.4b, item 2): only our installer's own line names
    /// the successors — the script's shell asks, its parent the root
    /// (`install-script`) or the root above it (`window-run`); any other
    /// descendant, a reused root pid, a process that runs no shell or a
    /// package manager's window is refused.
    #[test]
    fn only_the_window_s_installer_script_names_the_successors() {
        // 900 = nn-admin (requester) -> 800 (the script's shell) -> 700 (root)
        let procs: std::collections::HashMap<u32, (u32, u64)> = [
            (900, (800, 90)),
            (800, (700, 80)),
            (700, (1, 70)),
            (950, (900, 95)),
        ]
        .into_iter()
        .collect();
        let hop = |p: u32| procs.get(&p).copied().ok_or_else(|| format!("{p} gone"));
        let shell = |p: u32| Ok(p == 800);
        assert_eq!(
            installer_line(900, (700, 70), "window-run", &hop, &shell).unwrap(),
            800
        );
        assert_eq!(
            installer_line(900, (800, 80), "install-script", &hop, &shell).unwrap(),
            800
        );
        for (req, root, kind, why) in [
            (
                950,
                (700, 70),
                "window-run",
                "not asked by the window's script",
            ),
            (
                900,
                (700, 71),
                "window-run",
                "not asked by the window's script",
            ),
            (
                900,
                (700, 70),
                "install-script",
                "not asked by the window's script",
            ),
            (
                900,
                (800, 81),
                "install-script",
                "not asked by the window's script",
            ),
            (
                900,
                (700, 70),
                "package-manager",
                "names no upgrade's successors",
            ),
        ] {
            let e = installer_line(req, root, kind, &hop, &shell).unwrap_err();
            assert!(e.contains(why), "{req} {kind}: {e}");
        }
        let no_shell = |_: u32| Ok(false);
        let e = installer_line(900, (700, 70), "window-run", &hop, &no_shell).unwrap_err();
        assert!(e.contains("runs no system shell"), "{e}");
    }

    /// Named test (lot 2.4b, item 2): a flood of refusals signs at most
    /// [`REFUSALS_PER_MINUTE`] a minute and is never silent — the next
    /// signed one carries the count of those that were not.
    #[test]
    fn a_flood_of_refusals_is_signed_in_part_and_counted() {
        let t0 = std::time::Instant::now();
        let mut b = RefusalBudget::default();
        for _ in 0..REFUSALS_PER_MINUTE {
            assert_eq!(b.admit(t0), Some(0));
        }
        for _ in 0..100 {
            assert_eq!(b.admit(t0 + std::time::Duration::from_secs(30)), None);
        }
        assert_eq!(b.admit(t0 + std::time::Duration::from_secs(61)), Some(100));
        assert_eq!(b.admit(t0 + std::time::Duration::from_secs(62)), Some(0));
    }
}
