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
//! controlled stop. The agent opens each (never blocking), reads its facts
//! and its inode generation through that one descriptor, and then, in this
//! order ([`register_in`], fix round of #662, F2): writes the inode into
//! `SUCCESSOR_EXE_INODES` with no role — from then on the running set's
//! inode hooks refuse every write to it to every caller (root, the window's
//! members, the agent's family; each write is judged, a descriptor opened
//! before included), a truncation or another mode or owner, a shared
//! mapping, and to every caller outside the window its rename, removal and
//! links, an ioctl that changes its content or its generation (and, while
//! any successor is registered, every extent swap or move naming a file in
//! its argument); refuses it when a process maps it shared already (such a
//! mapping writes past every hook) or when any writable descriptor of it
//! exists (fix round 2 of #662, N1: [`no_other_writer`] — an extent swap
//! through one rewrites it with no hook judging the write); hashes it through the same descriptor and holds
//! the digest to the line of the tree's `MANIFEST.sha256` for the role
//! binary ([`manifest_digest`]: the manifest of the tree whose script the
//! window runs — root's, not writable by others; not signed); and only then
//! gives the entry its role (with its generation and the window's) and
//! marks it in the pinned `EXEC_MARKS` (`MARK_ROLE`, the mapping verdict):
//! the hooks it leaves behind take them for the roles' successors.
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
    manifest_line(text, name)?.ok_or_else(|| format!("MANIFEST.sha256 names no {name}"))
}

/// [`manifest_digest`], `None` when no line names `name` (lot 2.4c: the
/// configure hook has one name per package format).
fn manifest_line(text: &str, name: &str) -> Result<Option<[u8; 32]>, String> {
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
    Ok(found)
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
pub(crate) fn inode_generation(file: &std::fs::File) -> std::io::Result<u32> {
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

/// Lot 2.4b (fix round, F2): one staged role binary opened for its
/// registration — its descriptor, what was read of it through that
/// descriptor before its hash (owner, mode, device, inode, generation), and
/// the digest the tree's `MANIFEST.sha256` gives it.
#[derive(Debug)]
pub struct Opened {
    pub file: std::fs::File,
    pub successor: Successor,
    pub want: [u8; 32],
}

/// Open `path`, the binary for `role` where `placement` says it is — the
/// staged copy, or (lot 2.4c: the package flow) the installed file — no
/// symbolic link followed, never blocking: a FIFO put there is refused, not
/// waited on; read its facts and its inode generation through that
/// descriptor, judged ([`judge_placed`]) against `installed`'s. Nothing is
/// hashed yet: the inode is protected first ([`register_in`]).
pub fn open_staged(
    role: u8,
    path: &Path,
    installed: &Path,
    want: [u8; 32],
    placement: Placement,
) -> Result<Opened, String> {
    let what = role_name(role);
    let file = antitamper_bpf::kernel_roots::open(
        path,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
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
    let mut s = judge_placed(role, path, installed, f, i, placement)?;
    s.i_generation = inode_generation(&file).map_err(|e| {
        format!(
            "{what} {}: its file system gives no inode generation ({e}): a reused inode number \
             could not be told from it",
            path.display()
        )
    })?;
    Ok(Opened {
        file,
        successor: s,
        want,
    })
}

/// The SHA-256 of what `file` holds, read through it from its start.
fn digest_of(file: &mut std::fs::File) -> std::io::Result<[u8; 32]> {
    use sha2::Digest;
    use std::io::{Read, Seek};
    file.seek(std::io::SeekFrom::Start(0))?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

/// Lot 2.4b (fix round, F2): the kernel map's two operations, as
/// [`register_in`] uses them (a fake one in the tests).
pub trait EntryMap {
    fn put(&mut self, key: &InodeKey, entry: SuccessorEntry) -> Result<(), String>;
    fn drop_key(&mut self, key: &InodeKey);
}

impl EntryMap for HashMap<MapData, AyaInodeKey, PodSuccessor> {
    fn put(&mut self, key: &InodeKey, entry: SuccessorEntry) -> Result<(), String> {
        self.insert(&AyaInodeKey(*key), &PodSuccessor(entry), 0)
            .map_err(|e| e.to_string())
    }
    fn drop_key(&mut self, key: &InodeKey) {
        let _ = self.remove(&AyaInodeKey(*key));
    }
}

/// Lot 2.4b (fix round, F2): the registration of the opened successors for
/// the window `generation`, in the order that keeps what is hashed what
/// the kernel keeps:
/// 1. each inode PROTECTED first — its entry written with no role (role
///    0: no process is taken for a successor by it yet): from here the
///    running set's hooks refuse every write to it (each write: a
///    descriptor opened before too), a shared mapping, a truncation, its
///    attributes, and outside the window its rename, removal and links;
/// 2. a shared mapping of it made before (`shared`: what such a mapping
///    writes no hook judges) refuses the registration;
/// 3. fix round 2 of #662 (N1): so does any writable descriptor of it
///    (`writers`, [`no_other_writer`]: the kernel's count of its writable
///    open files — one opened before the protection, passed over a socket
///    or held by io_uring included): an extent swap or a move of extents
///    through such a descriptor rewrites it with no `file_permission`, and
///    from step 1 no new one can be opened;
/// 4. then hashed through the same descriptor, the digest held to the
///    tree's manifest;
/// 5. then committed: the entry given its role.
///
/// Any failure drops every entry written: nothing is left half registered.
pub fn register_in(
    map: &mut dyn EntryMap,
    generation: u64,
    opened: &mut [Opened],
    shared: &dyn Fn(&InodeKey) -> Vec<String>,
    writers: &dyn Fn(&std::fs::File) -> Result<(), String>,
) -> Result<Vec<Successor>, String> {
    if generation == 0 {
        return Err("no window named: no successor is staged".to_string());
    }
    for (i, o) in opened.iter().enumerate() {
        if opened[..i]
            .iter()
            .any(|p| p.successor.role == o.successor.role)
        {
            return Err(format!(
                "two successors for one role ({})",
                role_name(o.successor.role)
            ));
        }
    }
    let keys: Vec<InodeKey> = opened.iter().map(|o| o.successor.key).collect();
    let undo = |map: &mut dyn EntryMap, why: String| {
        for k in &keys {
            map.drop_key(k);
        }
        Err(why)
    };
    let entry = |o: &Opened, role: u32| SuccessorEntry {
        role,
        i_generation: o.successor.i_generation,
        window_generation: generation,
    };
    // 1. protected first
    for o in opened.iter() {
        if let Err(e) = map.put(&o.successor.key, entry(o, 0)) {
            return undo(
                map,
                format!("{SUCCESSOR_MAP_NAME}: {}: {e}", o.successor.path.display()),
            );
        }
    }
    // 2. no shared mapping made before
    for o in opened.iter() {
        let by = shared(&o.successor.key);
        if !by.is_empty() {
            return undo(
                map,
                format!(
                    "{} {} is mapped shared ({}): a write through that mapping is judged by no \
                     hook — not registered",
                    role_name(o.successor.role),
                    o.successor.path.display(),
                    by.join(", ")
                ),
            );
        }
    }
    // 3. fix round 2 of #662 (N1): no writable descriptor of it anywhere
    for o in opened.iter() {
        if let Err(why) = writers(&o.file) {
            return undo(
                map,
                format!(
                    "{} {}: {why} — an extent swap through it rewrites the file with no hook \
                     judging the write: not registered",
                    role_name(o.successor.role),
                    o.successor.path.display(),
                ),
            );
        }
    }
    // 4. hashed through the same descriptor
    for o in opened.iter_mut() {
        let what = role_name(o.successor.role);
        let got = match digest_of(&mut o.file) {
            Ok(d) => d,
            Err(e) => {
                let why = format!("{what} {}: {e}", o.successor.path.display());
                return undo(map, why);
            }
        };
        if let Err(why) = held_to_manifest(what, &o.successor.path, &got, &o.want) {
            return undo(map, why);
        }
        o.successor.sha256 = got;
    }
    // 5. committed
    for o in opened.iter() {
        if let Err(e) = map.put(&o.successor.key, entry(o, u32::from(o.successor.role))) {
            return undo(
                map,
                format!("{SUCCESSOR_MAP_NAME}: {}: {e}", o.successor.path.display()),
            );
        }
    }
    Ok(opened.iter().map(|o| o.successor.clone()).collect())
}

/// Lot 2.4b (fix round, F2): every process that maps the inode `key`
/// shared (`/proc/<pid>/maps`: an `s` mapping of its device and inode), as
/// "pid <n>".
pub fn shared_mappings(key: &InodeKey) -> Vec<String> {
    shared_mappings_under(Path::new("/proc"), key)
}

/// [`shared_mappings`] under the process table `proc`. Lot 2.8i: each
/// `maps` read bounded ([`nn_core::posture::host::read_memory_view_with`]):
/// a process whose memory-map lock is held (a user's FUSE fault) is
/// unread — named, the successors refused — never waited on.
fn shared_mappings_under(proc: &Path, key: &InodeKey) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(pids) = antitamper_bpf::kernel_roots::read_dir(proc) else {
        return vec![format!("{} unreadable", proc.display())];
    };
    for pid in pids {
        let Some(pid) = pid.to_str().and_then(|p| p.parse::<u32>().ok()) else {
            continue;
        };
        let read = nn_core::posture::host::read_memory_view_with(
            &proc.join(pid.to_string()).join("maps"),
            |p: &Path| antitamper_bpf::kernel_roots::read_all(p),
        )
        .and_then(|bytes| {
            String::from_utf8(bytes).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "stream did not contain valid UTF-8",
                )
            })
        });
        match read {
            Ok(text) if maps_share(&text, key) => out.push(format!("pid {pid}")),
            Ok(_) => {}
            // gone meanwhile: it maps nothing any more
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ESRCH) => {}
            // unread: not known to map nothing (refused)
            Err(e) => out.push(format!("pid {pid} (its mappings unread: {e})")),
        }
    }
    out
}

/// Lot 2.4b (fix round 2 of #662, N1): `Ok` when no writable open file of
/// the inode `file` refers to exists anywhere — the kernel's own count
/// (`i_writecount`), read as a read lease taken and given back at once on
/// `file` (`F_SETLEASE` `F_RDLCK`: `EAGAIN` while any is open for writing —
/// a descriptor of any process, one in flight over a socket, io_uring's,
/// a writable shared mapping's). Nothing waits on the lease's signal: a
/// truncation racing its microseconds breaks it, and that signal — set to
/// `SIGURG` first, ignored by default, where the default `SIGIO` would end
/// a process — is refused to the agent by its own `file_send_sigiotask`
/// hook anyway (the one other owner arming of the agent's code, allowed by
/// `the_agent_and_the_watchdog_never_arm_a_file_s_owner`).
/// Any other failure of the lease (leases off, a file system without them)
/// is `Err` too: not proven, not registered.
pub fn no_other_writer(file: &std::fs::File) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    /// `F_SETSIG` (`<asm-generic/fcntl.h>`: 10 on x86-64 and arm64), which
    /// the libc crate does not name for this target.
    const F_SETSIG: libc::c_int = 10;
    let fd = file.as_raw_fd();
    // SAFETY: fcntl on a descriptor this call borrows; no memory passed.
    if unsafe { libc::fcntl(fd, F_SETSIG, libc::SIGURG) } != 0 {
        return Err(format!(
            "its lease signal not set ({}): no writer can be proven absent",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: as above.
    if unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EAGAIN) {
            "it is open for writing (a writable descriptor or mapping exists)".to_string()
        } else {
            format!("no read lease ({e}): no writer can be proven absent")
        });
    }
    // SAFETY: as above.
    unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK) };
    Ok(())
}

/// Whether a `/proc/<pid>/maps` text has a shared mapping of `key` (its
/// device printed `major:minor` in hex, the kernel's `dev_t` packing
/// `major << 20 | minor`).
fn maps_share(text: &str, key: &InodeKey) -> bool {
    text.lines().any(|line| {
        let mut f = line.split_whitespace();
        let (Some(_), Some(perms), Some(_), Some(dev), Some(ino)) =
            (f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            return false;
        };
        if perms.as_bytes().get(3) != Some(&b's') || ino.parse::<u64>().ok() != Some(key.ino) {
            return false;
        }
        let Some((maj, min)) = dev.split_once(':') else {
            return false;
        };
        match (u64::from_str_radix(maj, 16), u64::from_str_radix(min, 16)) {
            (Ok(maj), Ok(min)) => (maj << 20 | min) == key.dev,
            _ => false,
        }
    })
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
/// shell, its direct child). Lot 2.4c (the package flow): for a
/// `package-manager` root, the script our package's scriptlet runs (the
/// deb postinst, the rpm `%post`: a system shell, the root's direct child)
/// — that scriptlet or the script naming our package in its environment
/// (`ours`: `DPKG_MAINTSCRIPT_PACKAGE`, or the `RPM_PACKAGE_NAME` our rpm
/// hooks export). A name any process can give itself is never the
/// identity on its own: [`requester_line`] then holds both scripts of the
/// line to our package's manifest by their content. `hop` gives a
/// process's parent and start, `shell` whether it runs a system shell.
/// `Ok` the script's shell (its pid); `Err` why.
pub fn installer_line(
    requester: u32,
    (root_tgid, root_start): (u32, u64),
    root_kind: &str,
    hop: &dyn Fn(u32) -> Result<(u32, u64), String>,
    shell: &dyn Fn(u32) -> Result<bool, String>,
    ours: &dyn Fn(u32) -> Result<bool, String>,
) -> Result<u32, String> {
    let (script, _) = hop(requester)?;
    let (above, script_start) = hop(script)?;
    let root_ok = match root_kind {
        "install-script" => script == root_tgid && script_start == root_start,
        "window-run" => above == root_tgid && hop(root_tgid)?.1 == root_start,
        "package-manager" => {
            let (pm, _) = hop(above)?;
            if pm != root_tgid || hop(root_tgid)?.1 != root_start {
                return Err(format!(
                    "a package-manager window names no upgrade's successors but through our \
                     package's scriptlet: the requester {requester}'s script {script} is not run \
                     by a scriptlet the root {root_tgid} started"
                ));
            }
            if !shell(above)? {
                return Err(format!(
                    "the requester's scriptlet {above} runs no system shell: not our package's"
                ));
            }
            if !(ours(script)? || ours(above)?) {
                return Err(format!(
                    "a package-manager window names no upgrade's successors but through our \
                     package's scriptlet: neither {above} nor {script} is our package's"
                ));
            }
            true
        }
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

/// Lot 2.4c: the names our package's `MANIFEST.sha256` gives the hook
/// that names a package flow's successors (the configure step): the
/// deb's `postinst` as dpkg runs it, the rpm's `%post` as rpm writes it
/// for its shell (`deploy/release/mk-packages.sh`). The pre-unpack hook
/// names none.
pub const CONFIGURE_HOOKS: [&str; 2] = ["deb-postinst", "rpm-post"];

/// Lot 2.4c: the script our configure hook runs, by its manifest name.
pub const PACKAGE_SCRIPT: &str = "install.sh";

/// Lot 2.4c: the file a shell of our package's line runs — the shell
/// `exe` with its command line `argv`, read by the one reader of an
/// interpreter's options (`posture::script_args`, as a script root's shell
/// is): an absolute path. dpkg runs a maintainer script by its path (the
/// kernel gives its `#!` shell that path), rpm its scriptlet's copy
/// (`/bin/sh <file> <n>`), our hook `bash <install.sh>`. A shell given code
/// (`-c`, `-s`), running no script, or whose options are not understood
/// runs nothing that is held to the manifest here: refused. The file's
/// content is what is judged ([`file_digest`] against the manifest).
pub fn shell_file(exe: &str, argv: &[String]) -> Result<PathBuf, String> {
    use nn_core::posture::script_args::Runs;
    match nn_core::posture::lineage::ExecIdentity::of_exec(exe, argv).runs {
        Runs::Script(s) if s.starts_with('/') => Ok(PathBuf::from(&*s)),
        Runs::Script(s) => Err(format!(
            "the shell runs {s:?}, not a script file by its absolute path"
        )),
        Runs::Code => Err("the shell is given code (-c, -s): no script file".to_string()),
        Runs::Inline => Err("the shell runs no script file".to_string()),
        Runs::Unknown(_) => Err("the shell's options are not understood".to_string()),
    }
}

/// Lot 2.4c: the SHA-256 of the file `path` — one descriptor, opened
/// without following a symbolic link and never blocking: root's regular
/// file that others may not write, at most 4 MiB.
pub fn file_digest(path: &Path) -> Result<[u8; 32], String> {
    let mut file = antitamper_bpf::kernel_roots::open(
        path,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    let m = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > 4 << 20 {
        return Err(format!(
            "{} is not root's regular file of at most 4 MiB that others may not write",
            path.display()
        ));
    }
    digest_of(&mut file).map_err(|e| format!("{}: {e}", path.display()))
}

/// Lot 2.4c: both scripts of a package flow's line are our package's, by
/// their content — the scriptlet runs our configure hook (`scriptlet`, the
/// digest of the file its shell runs, is the manifest's for one of
/// [`CONFIGURE_HOOKS`]) and the script it started is our `install.sh`
/// (`script`, the manifest's [`PACKAGE_SCRIPT`]). Another package's
/// scriptlet in the same transaction runs its own hook: refused, whatever
/// its environment names.
pub fn package_scripts_ours(
    manifest: &str,
    scriptlet: [u8; 32],
    script: [u8; 32],
) -> Result<(), String> {
    let mut hooks = 0;
    let mut matched = false;
    for hook in CONFIGURE_HOOKS {
        if let Some(d) = manifest_line(manifest, hook)? {
            hooks += 1;
            matched |= d == scriptlet;
        }
    }
    if hooks == 0 {
        return Err(format!(
            "MANIFEST.sha256 names no configure hook ({}): the package names no successors",
            CONFIGURE_HOOKS.join(", ")
        ));
    }
    if !matched {
        return Err(format!(
            "the scriptlet runs no configure hook of our package (its file's SHA-256 is not \
             MANIFEST.sha256's {}): another package's scriptlet names no successors",
            CONFIGURE_HOOKS.join(" or ")
        ));
    }
    if manifest_digest(manifest, PACKAGE_SCRIPT)? != script {
        return Err(format!(
            "the scriptlet's script is not our package's {PACKAGE_SCRIPT} (its SHA-256 is not \
             MANIFEST.sha256's)"
        ));
    }
    Ok(())
}

/// Lot 2.4c: what [`requester_line`] reads of the processes: a process's
/// parent and start (`hop`), whether it runs a system shell (`shell`),
/// whether its environment names our package (`named`), the manifest of
/// the tree whose script a shell runs (`manifest`), the SHA-256 of the
/// file a shell runs (`digest`: [`shell_file`], [`file_digest`]), and the
/// SHA-256s of the regular files a process holds open (`open`: the
/// shell's own descriptor of its script — dash keeps it on fd 10, bash on
/// 255 —, read through `/proc/<pid>/fd`).
pub struct LineReaders<'a> {
    pub hop: &'a dyn Fn(u32) -> Result<(u32, u64), String>,
    pub shell: &'a dyn Fn(u32) -> Result<bool, String>,
    pub named: &'a dyn Fn(u32) -> Result<bool, String>,
    pub manifest: &'a dyn Fn(u32) -> Result<String, String>,
    pub digest: &'a dyn Fn(u32) -> Result<[u8; 32], String>,
    pub open: &'a dyn Fn(u32) -> Result<Vec<[u8; 32]>, String>,
}

/// The fix round of #674 (P2-C): the file at a shell's script path is
/// what it runs only if the shell holds that content open too — a file
/// rewritten after the shell read it, then put back, would otherwise be
/// judged in place of the code that runs (as the 2.3b script root is held
/// by its descriptor).
fn held_open(what: &str, pid: u32, digest: [u8; 32], open: &[[u8; 32]]) -> Result<(), String> {
    if open.contains(&digest) {
        Ok(())
    } else {
        Err(format!(
            "the requester's {what} {pid}: its shell does not hold the file at its path open \
             (the content judged is not the one it runs)"
        ))
    }
}

/// Lot 2.4c: whether `requester` names successors in a window of
/// `root_kind` rooted at `root`, and the manifest they are held to. The
/// line of [`installer_line`]; for a package manager's window, both
/// scripts of that line held to the manifest by their content
/// ([`package_scripts_ours`]): only our package's configure hook, in the
/// transaction the window was opened for, names its unpack's successors.
/// `Ok` (the script's pid, its tree's manifest); `Err` why.
pub fn requester_line(
    requester: u32,
    root: (u32, u64),
    root_kind: &str,
    r: &LineReaders<'_>,
) -> Result<(u32, String), String> {
    let script = installer_line(requester, root, root_kind, r.hop, r.shell, r.named)?;
    let manifest = (r.manifest)(script)?;
    if root_kind == "package-manager" {
        let (scriptlet, _) = (r.hop)(script)?;
        let scriptlet_digest = (r.digest)(scriptlet)
            .map_err(|e| format!("the requester's scriptlet {scriptlet}: {e}"))?;
        let script_digest =
            (r.digest)(script).map_err(|e| format!("the requester's script {script}: {e}"))?;
        package_scripts_ours(&manifest, scriptlet_digest, script_digest)
            .map_err(|e| format!("the requester's scriptlet {scriptlet}: {e}"))?;
        held_open(
            "scriptlet",
            scriptlet,
            scriptlet_digest,
            &(r.open)(scriptlet)?,
        )?;
        held_open("script", script, script_digest, &(r.open)(script)?)?;
    }
    Ok((script, manifest))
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

/// Where a successor is: staged beside the role binary (our installer's
/// upgrade renames it over that file after the stop), or already at the
/// role binary's path (lot 2.4c: the package manager unpacked it there
/// while this agent ran on; `running` is the (device, inode) of the image
/// the role runs now, which the successor must not be).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    Staged,
    Installed { running: Option<(u64, u64)> },
}

/// Lot 2.4c: the tree of our packages' data (`install.sh`, the payload's
/// `MANIFEST.sha256`): the only one whose script names a package flow's
/// successors.
pub const PACKAGE_TREE: &str = "/usr/share/northnarrow";

/// Lot 2.4c: the placement a window of `root_kind` names its successors
/// in, `running` the role's running image: a package manager's window
/// names the installed files (its unpack put them there), any other our
/// installer's staged ones.
pub fn placement_for(root_kind: &str, running: Option<(u64, u64)>) -> Placement {
    if root_kind == "package-manager" {
        Placement::Installed { running }
    } else {
        Placement::Staged
    }
}

/// Lot 2.4c: the path of the image `/proc/self/exe` names — the kernel
/// appends ` (deleted)` once the package manager renamed a new file over
/// it (the image runs on, by its inode).
pub fn image_path(link: &Path) -> PathBuf {
    match link.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
        Some(s) => PathBuf::from(s),
        None => link.to_path_buf(),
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
    shape(what, path, installed, Placement::Staged)?;
    let f = stat(path).map_err(|e| format!("{what} {}: {e}", path.display()))?;
    let i = stat(installed).map_err(|e| format!("{}: {e}", installed.display()))?;
    judge_facts(role, path, installed, f, i)
}

/// The path checks of [`judge`]: absolute, beside `installed`, not it — or,
/// [`Placement::Installed`], `installed` itself.
fn shape(what: &str, path: &Path, installed: &Path, placement: Placement) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("{what} {} is not an absolute path", path.display()));
    }
    if let Placement::Installed { .. } = placement {
        if path != installed {
            return Err(format!(
                "{what} {} is not {} (a package's successor is the file its unpack installed)",
                path.display(),
                installed.display()
            ));
        }
        return Ok(());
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
    judge_placed(role, path, installed, f, i, Placement::Staged)
}

/// [`judge_facts`] for a successor where `placement` says. Installed (the
/// package flow): the file at the role binary's path, never the image the
/// role runs now (an unpack that did not replace it names no successor).
pub fn judge_placed(
    role: u8,
    path: &Path,
    installed: &Path,
    f: FileFacts,
    i: FileFacts,
    placement: Placement,
) -> Result<Successor, String> {
    let what = role_name(role);
    shape(what, path, installed, placement)?;
    if let Placement::Installed {
        running: Some((dev, ino)),
    } = placement
    {
        if (f.dev, f.ino) == (dev, ino) {
            return Err(format!(
                "{what} {} is the image this role runs now (the package manager did not replace it)",
                path.display()
            ));
        }
    }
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

/// Register the opened successors for the window `generation` (replacing
/// any earlier ones; one per role) in the kernel's map, in
/// [`register_in`]'s order — protected, checked for a shared mapping,
/// hashed through their descriptors, committed — then marked in the pinned
/// `EXEC_MARKS` of `pin_root`. The successors written, or why not (nothing
/// is left half written).
pub fn stage_opened(
    pin_root: Option<&Path>,
    generation: u64,
    mut opened: Vec<Opened>,
) -> Result<Vec<Successor>, String> {
    let lock = MAP
        .get()
        .ok_or_else(|| format!("{SUCCESSOR_MAP_NAME} is not held by this start"))?;
    clear();
    let successors = {
        let mut map = lock.lock();
        register_in(
            &mut *map,
            generation,
            &mut opened,
            &shared_mappings,
            &no_other_writer,
        )?
    };
    *STAGED.lock() = (generation, successors.clone());
    if let Some(root) = pin_root {
        if let Err(e) = super::bpf_defense::mark_successors(root, &images()) {
            clear();
            return Err(format!("marking the successors: {e}"));
        }
    }
    Ok(successors)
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
        assert!(
            stage_opened(None, 1, Vec::new())
                .unwrap_err()
                .contains("not held")
        );
        assert!(images().is_empty());
        assert!(staged().is_empty());
        assert!(!retain_window(None), "nothing staged, nothing cleared");
    }

    /// The kernel map, as [`register_in`] uses it: what it holds (inode →
    /// role) and each operation in order.
    #[derive(Default)]
    struct FakeMap {
        now: std::collections::BTreeMap<u64, u32>,
        log: Vec<String>,
    }

    impl EntryMap for FakeMap {
        fn put(&mut self, key: &InodeKey, entry: SuccessorEntry) -> Result<(), String> {
            self.now.insert(key.ino, entry.role);
            self.log
                .push(format!("put {} role {}", key.ino, entry.role));
            Ok(())
        }
        fn drop_key(&mut self, key: &InodeKey) {
            self.now.remove(&key.ino);
            self.log.push(format!("drop {}", key.ino));
        }
    }

    /// A staged file holding `body`, opened for `role`, its manifest digest
    /// that of `want_body`.
    fn opened(dir: &Path, role: u8, ino: u64, body: &[u8], want_body: &[u8]) -> Opened {
        use sha2::Digest;
        let path = dir.join(format!("staged-{ino}"));
        std::fs::write(&path, body).unwrap();
        Opened {
            file: std::fs::File::open(&path).unwrap(),
            successor: Successor {
                key: InodeKey { dev: 1, ino },
                role,
                path,
                i_generation: 7,
                sha256: [0; 32],
            },
            want: sha2::Sha256::digest(want_body).into(),
        }
    }

    /// Named test (lot 2.4b fix round of #662, F2): each successor's inode
    /// is protected (its entry written, no role yet) BEFORE it is hashed
    /// through its descriptor, and given its role only once its digest is
    /// the manifest's — a write that lands between the protection and the
    /// hash (here: made while the shared-mapping check runs, after the
    /// protection) is in what is hashed, so the registration is refused and
    /// every entry dropped. Hashing first and protecting after (the head's
    /// order) registered the rewritten inode.
    #[test]
    fn a_successor_is_protected_before_its_hash_and_given_its_role_after() {
        let dir = tempfile::tempdir().unwrap();
        let mut map = FakeMap::default();
        let mut ok = vec![
            opened(dir.path(), ROLE_AGENT, 11, b"agent", b"agent"),
            opened(dir.path(), ROLE_WATCHDOG, 12, b"watchdog", b"watchdog"),
        ];
        let seen = parking_lot::Mutex::new(Vec::new());
        let shared = |k: &InodeKey| {
            seen.lock().push(k.ino);
            Vec::new()
        };
        let got = register_in(&mut map, 5, &mut ok, &shared, &no_writer).unwrap();
        assert_eq!(
            map.log,
            [
                "put 11 role 0",
                "put 12 role 0",
                "put 11 role 2",
                "put 12 role 1"
            ]
        );
        assert_eq!(*seen.lock(), [11, 12], "checked once protected");
        use sha2::Digest;
        assert_eq!(
            got[0].sha256,
            <[u8; 32]>::from(sha2::Sha256::digest(b"agent"))
        );

        // rewritten after the protection began: in the hash, refused
        let mut map = FakeMap::default();
        let mut late = vec![opened(dir.path(), ROLE_AGENT, 21, b"agent", b"agent")];
        let target = late[0].successor.path.clone();
        let rewrite = |_: &InodeKey| {
            std::fs::write(&target, b"planted").unwrap();
            Vec::new()
        };
        let e = register_in(&mut map, 5, &mut late, &rewrite, &no_writer).unwrap_err();
        assert!(e.contains("is not the tree's"), "{e}");
        assert!(map.now.is_empty(), "every entry dropped: {:?}", map.log);
        assert_eq!(map.log, ["put 21 role 0", "drop 21"]);
    }

    /// No writable descriptor anywhere (`register_in`'s step 3 as a seam).
    fn no_writer(_: &std::fs::File) -> Result<(), String> {
        Ok(())
    }

    /// Named test (lot 2.4b, fix round 2 of #662, N1): a successor with a
    /// writable descriptor somewhere — one opened before the registration,
    /// through which an extent swap would rewrite it after its hash with no
    /// hook judging the write — is refused once protected: its entry
    /// dropped, nothing hashed, no role given. The head registered it.
    #[test]
    fn a_successor_with_a_writable_descriptor_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut map = FakeMap::default();
        let mut o = vec![
            opened(dir.path(), ROLE_AGENT, 41, b"agent", b"agent"),
            opened(dir.path(), ROLE_WATCHDOG, 42, b"watchdog", b"watchdog"),
        ];
        let none = |_: &InodeKey| Vec::new();
        let asked = parking_lot::Mutex::new(0);
        let writer = |_: &std::fs::File| {
            *asked.lock() += 1;
            if *asked.lock() == 2 {
                Err("it is open for writing (a writable descriptor or mapping exists)".to_string())
            } else {
                Ok(())
            }
        };
        let e = register_in(&mut map, 5, &mut o, &none, &writer).unwrap_err();
        assert!(
            e.contains("watchdog") && e.contains("open for writing"),
            "{e}"
        );
        assert!(e.contains("not registered"), "{e}");
        assert!(map.now.is_empty(), "every entry dropped: {:?}", map.log);
        assert_eq!(
            map.log,
            ["put 41 role 0", "put 42 role 0", "drop 41", "drop 42"],
            "asked once protected, nothing committed"
        );
        assert_eq!(o[0].successor.sha256, [0; 32], "not hashed");
    }

    /// Named test (lot 2.4b, fix round 2 of #662, N1): [`no_other_writer`]
    /// reads the kernel's own count of the inode's writable open files —
    /// another descriptor open for writing, then a writable shared mapping
    /// left after its descriptor was closed, each makes it `Err`; with none
    /// it is `Ok`, and the lease it takes is given back (a second read
    /// lease is taken again).
    #[test]
    fn no_other_writer_is_the_kernel_s_count_of_writable_files() {
        // in a test process of its own (lot M16's helper): a child another
        // test forks while the shared writable mapping below exists inherits
        // it, and the kernel counts the file writable until that child ends
        if !crate::fuse_testing::alone() {
            return;
        }
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("staged");
        std::fs::write(&path, vec![7u8; 4096]).unwrap();
        let ro = std::fs::File::open(&path).unwrap();
        no_other_writer(&ro).unwrap();
        no_other_writer(&ro).unwrap();
        let rw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let e = no_other_writer(&ro).unwrap_err();
        assert!(e.contains("open for writing"), "{e}");
        // SAFETY: a shared writable mapping of a file this test owns, unmapped below.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                rw.as_raw_fd(),
                0,
            )
        };
        assert_ne!(at, libc::MAP_FAILED);
        drop(rw);
        let e = no_other_writer(&ro).unwrap_err();
        assert!(e.contains("open for writing"), "the mapping's file: {e}");
        // SAFETY: the mapping made above.
        unsafe { libc::munmap(at, 4096) };
        no_other_writer(&ro).unwrap();
    }

    /// Named test (lot 2.4b fix round of #662, F2): a successor a process
    /// maps shared already — a mapping that writes past every hook — is
    /// refused, its protection dropped, nothing hashed or given a role.
    #[test]
    fn a_successor_mapped_shared_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut map = FakeMap::default();
        let mut o = vec![opened(dir.path(), ROLE_AGENT, 31, b"agent", b"agent")];
        let shared = |_: &InodeKey| vec!["pid 4242".to_string()];
        let e = register_in(&mut map, 5, &mut o, &shared, &no_writer).unwrap_err();
        assert!(e.contains("mapped shared (pid 4242)"), "{e}");
        assert!(map.now.is_empty());
        assert_eq!(o[0].successor.sha256, [0; 32], "not hashed");
        // what /proc/<pid>/maps prints: a shared mapping of the device and
        // inode, a private one is not
        let key = InodeKey {
            dev: 0xfd << 20 | 1,
            ino: 1234,
        };
        let line = |perms: &str, dev: &str, ino: u64| {
            format!("7f00-7f10 {perms} 00000000 {dev} {ino} /usr/local/bin/x.nn-new\n")
        };
        assert!(maps_share(&line("rw-s", "fd:01", 1234), &key));
        assert!(maps_share(&line("r--s", "fd:01", 1234), &key));
        assert!(!maps_share(&line("r-xp", "fd:01", 1234), &key));
        assert!(!maps_share(&line("rw-s", "fd:02", 1234), &key));
        assert!(!maps_share(&line("rw-s", "fd:01", 1235), &key));
    }

    /// Lot 2.8i: the scan for a shared mapping never waits on a process
    /// whose `maps` cannot be read now (its memory-map lock held: here a
    /// FIFO no one writes) — named unread within the bounded wait (the
    /// successors refused), the others still read.
    #[test]
    fn a_process_whose_mappings_are_held_is_named_unread_never_waited_on() {
        let proc = tempfile::tempdir().unwrap();
        let key = InodeKey {
            dev: 0xfd << 20 | 1,
            ino: 1234,
        };
        for pid in ["123", "124", "125"] {
            std::fs::create_dir_all(proc.path().join(pid)).unwrap();
        }
        let fifo = proc.path().join("123/maps");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        std::fs::write(
            proc.path().join("124/maps"),
            "7f00-7f10 r--s 00000000 fd:01 1234 /usr/local/bin/x.nn-new\n",
        )
        .unwrap();
        std::fs::write(
            proc.path().join("125/maps"),
            "7f00-7f10 r-xp 00000000 fd:01 1234 /usr/local/bin/x.nn-new\n",
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let root = proc.path().to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(shared_mappings_under(&root, &key));
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(5));
        // the reader given up waits in the FIFO's open: let it end — a
        // non-blocking open, which waits for no reader when none was started
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo);
        }
        let mut got = got.expect("the scan ends within the bounded wait");
        got.sort();
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            got[0].starts_with("pid 123 (its mappings unread: "),
            "{got:?}"
        );
        assert!(got[0].contains("not read within 500 ms"), "{got:?}");
        assert_eq!(got[1], "pid 124");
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
        // fix round of #662: through the registration's order
        let dir = tempfile::tempdir().unwrap();
        let file = || std::fs::File::open(dir.path()).unwrap();
        let o = |s: &Successor| Opened {
            file: file(),
            successor: s.clone(),
            want: [0; 32],
        };
        let mut map = FakeMap::default();
        let none = |_: &InodeKey| Vec::new();
        let e = register_in(&mut map, 4, &mut [o(&s), o(&twin)], &none, &no_writer).unwrap_err();
        assert!(e.contains("two successors for one role"), "{e}");
        let e = register_in(&mut map, 0, &mut [o(&s)], &none, &no_writer).unwrap_err();
        assert!(e.contains("no window named"), "{e}");
        assert!(map.log.is_empty(), "refused before anything is written");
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
        let ours = |_: u32| Ok(false);
        assert_eq!(
            installer_line(900, (700, 70), "window-run", &hop, &shell, &ours).unwrap(),
            800
        );
        assert_eq!(
            installer_line(900, (800, 80), "install-script", &hop, &shell, &ours).unwrap(),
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
            let e = installer_line(req, root, kind, &hop, &shell, &ours).unwrap_err();
            assert!(e.contains(why), "{req} {kind}: {e}");
        }
        let no_shell = |_: u32| Ok(false);
        let e = installer_line(900, (700, 70), "window-run", &hop, &no_shell, &ours).unwrap_err();
        assert!(e.contains("runs no system shell"), "{e}");
    }

    /// Named test (lot 2.4c, the package flow): a package manager's window
    /// names successors only through our package's scriptlet — the
    /// requester run by a system shell (the script) that the scriptlet, a
    /// system shell the root started, runs, one of the two marked as our
    /// package's (dpkg's `DPKG_MAINTSCRIPT_PACKAGE`, the `RPM_PACKAGE_NAME`
    /// our rpm hook exports for its script). Any other line is refused.
    #[test]
    fn a_package_s_scriptlet_names_the_successors_its_unpack_installed() {
        // 900 nn-admin -> 800 bash install.sh -> 750 sh postinst -> 700 dpkg
        let procs: std::collections::HashMap<u32, (u32, u64)> = [
            (900, (800, 90)),
            (800, (750, 80)),
            (750, (700, 75)),
            (700, (600, 70)),
            (600, (1, 60)),
            (950, (900, 95)),
            (960, (750, 96)),
        ]
        .into_iter()
        .collect();
        let hop = |p: u32| procs.get(&p).copied().ok_or_else(|| format!("{p} gone"));
        let shell = |p: u32| Ok(p == 800 || p == 750 || p == 900);
        let scriptlet = |p: u32| Ok(p == 750);
        let script = |p: u32| Ok(p == 800);
        let none = |_: u32| Ok(false);
        let root = (700, 70);
        assert_eq!(
            installer_line(900, root, "package-manager", &hop, &shell, &scriptlet).unwrap(),
            800
        );
        assert_eq!(
            installer_line(900, root, "package-manager", &hop, &shell, &script).unwrap(),
            800
        );
        for (req, root, shell, ours, why) in [
            // no process of the line is our package's
            (
                900,
                root,
                &shell as &dyn Fn(u32) -> Result<bool, String>,
                &none as &dyn Fn(u32) -> Result<bool, String>,
                "neither 750 nor 800",
            ),
            // another start of the root's pid
            (
                900,
                (700, 71),
                &shell,
                &scriptlet,
                "not run by a scriptlet the root 700 started",
            ),
            // the requester one process deeper: its script is not the scriptlet's
            (
                950,
                root,
                &shell,
                &scriptlet,
                "not run by a scriptlet the root 700 started",
            ),
            // the requester the scriptlet's own child: no script between
            (
                960,
                root,
                &shell,
                &scriptlet,
                "not run by a scriptlet the root 700 started",
            ),
            // the window's root one hop higher (the front end)
            (
                900,
                (600, 60),
                &shell,
                &scriptlet,
                "not run by a scriptlet the root 600 started",
            ),
        ] {
            let e = installer_line(req, root, "package-manager", &hop, shell, ours).unwrap_err();
            assert!(e.contains(why), "{req} {root:?}: {e}");
            assert!(e.contains("names no upgrade's successors"), "{e}");
        }
        let no_scriptlet_shell = |p: u32| Ok(p == 800);
        let e = installer_line(
            900,
            root,
            "package-manager",
            &hop,
            &no_scriptlet_shell,
            &scriptlet,
        )
        .unwrap_err();
        assert!(e.contains("scriptlet 750 runs no system shell"), "{e}");
        let no_script_shell = |p: u32| Ok(p == 750);
        let e = installer_line(
            900,
            root,
            "package-manager",
            &hop,
            &no_script_shell,
            &scriptlet,
        )
        .unwrap_err();
        assert!(e.contains("parent 800 runs no system shell"), "{e}");
    }

    /// Named test (lot 2.4c, the coordinator's strict delegation): in our
    /// package's transaction (the package manager's window, opened for our
    /// scriptlet), another package's scriptlet cannot register a successor
    /// — not by naming our package in its environment, not by running our
    /// `install.sh`: the file its shell runs is its own hook, not ours by
    /// the manifest's digest. Only our configure hook (deb or rpm), running
    /// our `install.sh`, names them; the manifest is the one the script's
    /// tree gives, and every refusal says why.
    #[test]
    fn another_package_s_scriptlet_in_the_same_transaction_names_no_successor() {
        use sha2::Digest;
        let d = |b: &[u8]| -> [u8; 32] { sha2::Sha256::digest(b).into() };
        let (deb_hook, rpm_hook, script, agent) = (
            b"our postinst".as_slice(),
            b"our %post".as_slice(),
            b"our install.sh".as_slice(),
            b"agent".as_slice(),
        );
        let manifest = format!(
            "{}  ./usr/bin/northnarrow-agent\n{}  ./usr/share/northnarrow/deploy/install.sh\n\
             {}  ./scriptlets/deb-postinst\n{}  ./scriptlets/rpm-post\n",
            hex::encode(d(agent)),
            hex::encode(d(script)),
            hex::encode(d(deb_hook)),
            hex::encode(d(rpm_hook)),
        );
        // 900 nn-admin -> 800 bash install.sh -> 750 sh <hook> -> 700 dpkg
        let procs: std::collections::HashMap<u32, (u32, u64)> = [
            (900, (800, 90)),
            (800, (750, 80)),
            (750, (700, 75)),
            (700, (600, 70)),
        ]
        .into_iter()
        .collect();
        let hop = |p: u32| procs.get(&p).copied().ok_or_else(|| format!("{p} gone"));
        let shell = |p: u32| Ok(p == 800 || p == 750);
        // the foreign scriptlet names our package itself (self-declared)
        let named = |_: u32| Ok(true);
        let man = manifest.clone();
        let read_manifest = move |p: u32| {
            assert_eq!(p, 800, "the manifest of the script's tree");
            Ok(man.clone())
        };
        let run = |hook: &[u8], scr: &[u8]| {
            let (hook, scr) = (hook.to_vec(), scr.to_vec());
            let digest = move |p: u32| match p {
                750 => Ok(d(&hook)),
                800 => Ok(d(&scr)),
                other => Err(format!("{other} read")),
            };
            // an honest shell holds the file at its path open
            let open = |p: u32| digest(p).map(|d| vec![[0; 32], d]);
            requester_line(
                900,
                (700, 70),
                "package-manager",
                &LineReaders {
                    hop: &hop,
                    shell: &shell,
                    named: &named,
                    manifest: &read_manifest,
                    digest: &digest,
                    open: &open,
                },
            )
        };
        for hook in [deb_hook, rpm_hook] {
            let (pid, m) = run(hook, script).unwrap();
            assert_eq!((pid, m.as_str()), (800, manifest.as_str()));
        }
        // another package's hook, its environment naming ours, running our install.sh
        let e = run(
            b"#!/bin/sh\nexec bash /usr/share/northnarrow/deploy/install.sh",
            script,
        )
        .unwrap_err();
        assert!(e.contains("the requester's scriptlet 750"), "{e}");
        assert!(
            e.contains("another package's scriptlet names no successors"),
            "{e}"
        );
        // our hook, but its script is not our install.sh
        let e = run(deb_hook, b"another script").unwrap_err();
        assert!(
            e.contains(&format!("not our package's {PACKAGE_SCRIPT}")),
            "{e}"
        );
        // the binary's digest is no hook's
        let e = run(agent, script).unwrap_err();
        assert!(e.contains("names no successors"), "{e}");
        // a manifest that names no configure hook: no package flow's successor
        assert!(
            package_scripts_ours("", d(deb_hook), d(script))
                .unwrap_err()
                .contains("names no configure hook")
        );
        let only_deb = format!(
            "{}  ./scriptlets/deb-postinst\n{}  ./usr/share/northnarrow/deploy/install.sh\n",
            hex::encode(d(deb_hook)),
            hex::encode(d(script))
        );
        assert!(package_scripts_ours(&only_deb, d(deb_hook), d(script)).is_ok());
        assert!(package_scripts_ours(&only_deb, d(rpm_hook), d(script)).is_err());
        // a hook named twice, or with no digest: refused, never guessed
        let twice = format!("{only_deb}{}  ./x/deb-postinst\n", hex::encode(d(deb_hook)));
        assert!(
            package_scripts_ours(&twice, d(deb_hook), d(script))
                .unwrap_err()
                .contains("twice")
        );
        // any other window kind reads no script's content
        let (pid, _) = requester_line(
            900,
            (800, 80),
            "install-script",
            &LineReaders {
                hop: &hop,
                shell: &shell,
                named: &|_| Ok(false),
                manifest: &|_| Ok(String::new()),
                digest: &|p| Err(format!("{p} read")),
                open: &|p| Err(format!("{p} descriptors read")),
            },
        )
        .unwrap();
        assert_eq!(pid, 800);
        // the line itself first: a requester the scriptlet's own child
        let e = requester_line(
            800,
            (700, 70),
            "package-manager",
            &LineReaders {
                hop: &hop,
                shell: &shell,
                named: &named,
                manifest: &|p| Err(format!("{p} manifest read")),
                digest: &|p| Err(format!("{p} read")),
                open: &|p| Err(format!("{p} descriptors read")),
            },
        )
        .unwrap_err();
        assert!(
            e.contains("not run by a scriptlet the root 700 started"),
            "{e}"
        );
    }

    /// Named test (the fix round of #674, P2-C): a package line's scripts
    /// are judged by what their shells run — the file at the path must also
    /// be held open by the shell. A scriptlet whose file was rewritten,
    /// read by its shell, then put back has our hook's digest at its path
    /// and other code open: refused; so is our install.sh's shell holding
    /// another file. An honest line (each shell holding its file) passes.
    #[test]
    fn a_package_line_s_scripts_are_judged_by_the_shell_s_descriptor() {
        use sha2::Digest;
        let d = |b: &[u8]| -> [u8; 32] { sha2::Sha256::digest(b).into() };
        let (hook, script) = (b"our postinst".as_slice(), b"our install.sh".as_slice());
        let manifest = format!(
            "{}  ./usr/share/northnarrow/deploy/install.sh\n{}  ./scriptlets/deb-postinst\n",
            hex::encode(d(script)),
            hex::encode(d(hook)),
        );
        let procs: std::collections::HashMap<u32, (u32, u64)> = [
            (900, (800, 90)),
            (800, (750, 80)),
            (750, (700, 75)),
            (700, (600, 70)),
        ]
        .into_iter()
        .collect();
        let hop = |p: u32| procs.get(&p).copied().ok_or_else(|| format!("{p} gone"));
        let shell = |p: u32| Ok(p == 800 || p == 750);
        let named = |_: u32| Ok(true);
        let man = |_: u32| Ok(manifest.clone());
        let at_path = |p: u32| match p {
            750 => Ok(d(hook)),
            800 => Ok(d(script)),
            other => Err(format!("{other} read")),
        };
        let line = |open: &dyn Fn(u32) -> Result<Vec<[u8; 32]>, String>| {
            requester_line(
                900,
                (700, 70),
                "package-manager",
                &LineReaders {
                    hop: &hop,
                    shell: &shell,
                    named: &named,
                    manifest: &man,
                    digest: &at_path,
                    open,
                },
            )
        };
        let other = d(b"other code");
        // each shell holds its file: ours
        assert_eq!(line(&|p| at_path(p).map(|x| vec![x])).unwrap().0, 800);
        // the scriptlet's shell runs other code than the file now at its path
        let e = line(&|p| match p {
            750 => Ok(vec![other]),
            p => at_path(p).map(|x| vec![x]),
        })
        .unwrap_err();
        assert!(
            e.contains("the requester's scriptlet 750: its shell does not hold"),
            "{e}"
        );
        // install.sh's shell holds another file
        let e = line(&|p| match p {
            800 => Ok(vec![other, d(hook)]),
            p => at_path(p).map(|x| vec![x]),
        })
        .unwrap_err();
        assert!(
            e.contains("the requester's script 800: its shell does not hold"),
            "{e}"
        );
        // descriptors that cannot be read: refused, never assumed
        let e = line(&|p| match p {
            800 => Err("800 descriptors gone".to_string()),
            p => at_path(p).map(|x| vec![x]),
        })
        .unwrap_err();
        assert!(e.contains("800 descriptors gone"), "{e}");
    }

    /// Named test (lot 2.4c): a package line's script is hashed only as
    /// root's regular file others may not write, through one descriptor
    /// that follows no symbolic link.
    #[test]
    fn a_package_line_s_script_is_hashed_only_as_root_s_file() {
        use sha2::Digest;
        let want: [u8; 32] = sha2::Sha256::digest(std::fs::read("/etc/passwd").unwrap()).into();
        assert_eq!(file_digest(Path::new("/etc/passwd")).unwrap(), want);
        let dir = tempfile::tempdir().unwrap();
        let mine = dir.path().join("hook");
        std::fs::write(&mine, b"x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
        let e = file_digest(&link).unwrap_err();
        assert!(e.contains("link"), "{e}");
        // SAFETY: geteuid reads the caller's id, nothing else
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let e = file_digest(&mine).unwrap_err();
        assert!(e.contains("not root's regular file"), "{e}");
        assert!(
            file_digest(Path::new("/etc"))
                .unwrap_err()
                .contains("not root's regular file")
        );
    }

    /// Named test (lot 2.4c): the file a shell of the package line runs is
    /// the script the one reader of an interpreter's options names, by its
    /// absolute path — never code or input it is given, never a path
    /// relative to a directory it chose.
    #[test]
    fn a_package_line_s_script_is_the_one_its_shell_runs_by_its_path() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let sh = "/usr/bin/dash";
        let bash = "/usr/bin/bash";
        for (exe, argv, want) in [
            (
                sh,
                a(&[
                    "/bin/sh",
                    "/var/lib/dpkg/info/northnarrow.postinst",
                    "configure",
                    "0.2",
                ]),
                "/var/lib/dpkg/info/northnarrow.postinst",
            ),
            (
                sh,
                a(&["/bin/sh", "/var/tmp/rpm-tmp.Ab12", "2"]),
                "/var/tmp/rpm-tmp.Ab12",
            ),
            (
                bash,
                a(&[
                    "bash",
                    "/usr/share/northnarrow/deploy/install.sh",
                    "--package-configure",
                ]),
                "/usr/share/northnarrow/deploy/install.sh",
            ),
            // an option the reader knows: the file it runs is still judged
            // by its content against the manifest
            (
                sh,
                a(&["/bin/sh", "-e", "/var/lib/dpkg/info/northnarrow.postinst"]),
                "/var/lib/dpkg/info/northnarrow.postinst",
            ),
        ] {
            assert_eq!(shell_file(exe, &argv).unwrap(), Path::new(want), "{argv:?}");
        }
        for (exe, argv) in [
            (
                sh,
                a(&[
                    "/bin/sh",
                    "-c",
                    "code",
                    "/var/lib/dpkg/info/northnarrow.postinst",
                ]),
            ),
            (sh, a(&["/bin/sh", "-s"])),
            (
                sh,
                a(&["/bin/sh", "-s", "/var/lib/dpkg/info/northnarrow.postinst"]),
            ),
            (bash, a(&["bash", "deploy/install.sh"])),
            (sh, a(&["/bin/sh"])),
            (sh, a(&[])),
        ] {
            assert!(shell_file(exe, &argv).is_err(), "{argv:?}");
        }
    }

    /// Named test (lot 2.4c, the package flow): a package manager's window
    /// names the installed files themselves — the role binary's own path,
    /// with the same checks as a staged file (root's, not writable by
    /// others, a regular file on its device) — and never the image the
    /// role runs now; any other window still names only staged files
    /// beside the installed one. `/proc/self/exe`'s ` (deleted)` (the
    /// path the package manager replaced) names the installed path.
    #[test]
    fn a_package_s_successor_is_the_installed_file_never_the_running_image() {
        let installed = Path::new("/usr/bin/northnarrow-agent");
        let staged = Path::new("/usr/bin/northnarrow-agent.nn-new");
        let i = facts(0, 0o100755, 2049, 77, true);
        let pkg = Placement::Installed {
            running: Some((2049, 10)),
        };
        let ok = judge_placed(ROLE_AGENT, installed, installed, i, i, pkg).unwrap();
        assert_eq!((ok.key.ino, ok.path.as_path()), (77, installed));
        // the watchdog's role: no running image is given
        let wd = Path::new("/usr/bin/northnarrow-watchdog");
        let ok = judge_placed(
            ROLE_WATCHDOG,
            wd,
            wd,
            i,
            i,
            Placement::Installed { running: None },
        )
        .unwrap();
        assert_eq!(ok.role, ROLE_WATCHDOG);
        for (path, f, placement, why) in [
            (
                installed,
                facts(0, 0o100755, 2049, 10, true),
                pkg,
                "the image this role runs now",
            ),
            (
                staged,
                facts(0, 0o100755, 2049, 77, true),
                pkg,
                "a package's successor is the file its unpack installed",
            ),
            (
                Path::new("usr/bin/northnarrow-agent"),
                facts(0, 0o100755, 2049, 77, true),
                pkg,
                "not an absolute path",
            ),
            (
                installed,
                facts(1000, 0o100755, 2049, 77, true),
                pkg,
                "not root's",
            ),
            (
                installed,
                facts(0, 0o100775, 2049, 77, true),
                pkg,
                "not root's",
            ),
            (
                installed,
                facts(0, 0o100755, 2049, 77, false),
                pkg,
                "not a regular file",
            ),
            (
                installed,
                facts(0, 0o100755, 2050, 77, true),
                pkg,
                "another file system",
            ),
            // our installer's window: the installed binary is never a successor
            (
                installed,
                facts(0, 0o100755, 2049, 77, true),
                Placement::Staged,
                "the installed binary itself",
            ),
        ] {
            let e = judge_placed(ROLE_AGENT, path, installed, f, i, placement).unwrap_err();
            assert!(
                e.contains(why),
                "{path:?} {placement:?}: the refusal does not say {why:?}"
            );
        }
        // the same device, another inode: only the inode tells them apart
        let e = judge_placed(
            ROLE_AGENT,
            installed,
            installed,
            facts(0, 0o100755, 2049, 10, true),
            i,
            Placement::Installed {
                running: Some((2050, 10)),
            },
        );
        assert!(e.is_ok(), "{e:?}");
        assert_eq!(
            placement_for("package-manager", Some((1, 2))),
            Placement::Installed {
                running: Some((1, 2))
            }
        );
        for kind in ["window-run", "install-script", "host-wide", ""] {
            assert_eq!(
                placement_for(kind, Some((1, 2))),
                Placement::Staged,
                "{kind}"
            );
        }
        for (link, want) in [
            (
                "/usr/bin/northnarrow-agent (deleted)",
                "/usr/bin/northnarrow-agent",
            ),
            ("/usr/bin/northnarrow-agent", "/usr/bin/northnarrow-agent"),
            ("/usr/bin/a (deleted) b", "/usr/bin/a (deleted) b"),
            ("/usr/bin/a (deleted) (deleted)", "/usr/bin/a (deleted)"),
        ] {
            assert_eq!(image_path(Path::new(link)), Path::new(want), "{link}");
        }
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
