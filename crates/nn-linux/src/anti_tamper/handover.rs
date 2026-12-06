//! Lot 2.4b: the signed handover manifest — the set an upgrade hands over.
//!
//! When its installer asks the controlled stop with the successors
//! registered ([`super::successor`]), the old agent writes, BEFORE it
//! stops, the list of every pin of its set (its path below the pin root,
//! what it holds and that object's id: `antitamper_bpf::held::inventory`),
//! the window's generation, the stop's boot time and its pid, signed with
//! the agent's key ([`MANIFEST_PATH`]). The pin root then moves aside
//! (`antitamper_bpf::handover_dir`) and stays attached. The new agent — the
//! same key, which an upgrade keeps — verifies the signature and adopts
//! only the pins the manifest names, holding the object it names
//! (`antitamper_bpf::held::adopt_predecessor`): anything else under the
//! handover directory is foreign (censused, signed), never released by it.
//! A manifest that does not verify adopts nothing and never blocks the
//! start: the directory is a leftover ([`take`]), its pins foreign (signed,
//! High), and the new start enforces alone on its own root.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use antitamper_bpf::held::{ObjKind, PinEntry};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

use crate::keys::Signer;

/// Where the old agent writes the signed manifest (the agent's evidence
/// directory: it survives the upgrade, the new agent reads it).
pub const MANIFEST_PATH: &str = "/var/lib/northnarrow/handover.manifest";

/// The manifest's first line.
const MAGIC: &str = "northnarrow-handover 2";

/// The longest manifest read (a set has about a hundred pins).
pub const MANIFEST_MAX_BYTES: u64 = 256 << 10;

/// The agent's key for the manifest, installed at the start.
static SIGNER: OnceLock<Arc<dyn Signer>> = OnceLock::new();

/// Install the agent's key (the start's, once).
pub fn install_signer(s: Arc<dyn Signer>) {
    let _ = SIGNER.set(s);
}

/// The set an upgrade hands over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The trusted-installer window the successors were registered in.
    pub generation: u64,
    /// When the old agent stopped (`CLOCK_BOOTTIME`, ns): the handover's
    /// span starts here.
    pub stopped_boot_ns: u64,
    /// The old agent's pid.
    pub agent_pid: u32,
    /// Fix round of #662: the boot it was written in
    /// (`/proc/sys/kernel/random/boot_id`) — another boot's is no
    /// handover's (a pin directory never outlives its boot).
    pub boot_id: String,
    /// Fix round of #662 (F3): the next pin root the old agent made for its
    /// successor ([`make_next_root`]), `(dev, ino)` as the kernel packs
    /// them: the new agent pins only into that directory.
    pub next_root: (u64, u64),
    /// Every pin of the set.
    pub pins: Vec<PinEntry>,
}

/// A pin's path below the root is one the manifest can name: relative,
/// plain components, no white space.
fn nameable(rel: &Path) -> bool {
    use std::path::Component;
    let s = rel.to_string_lossy();
    !s.is_empty()
        && !s.chars().any(char::is_whitespace)
        && rel.components().all(|c| matches!(c, Component::Normal(_)))
}

impl Manifest {
    /// The signed body: one field per line, one line per pin (sorted).
    pub fn body(&self) -> Result<String, String> {
        let mut pins = self.pins.clone();
        pins.sort();
        if self.boot_id.is_empty() || self.boot_id.chars().any(|c| !c.is_ascii_graphic()) {
            return Err(format!("the boot id {:?} cannot be named", self.boot_id));
        }
        let mut out = format!(
            "{MAGIC}\ngeneration {}\nstopped_boot_ns {}\nagent_pid {}\nboot_id {}\nnext_root {} {}\n",
            self.generation,
            self.stopped_boot_ns,
            self.agent_pid,
            self.boot_id,
            self.next_root.0,
            self.next_root.1
        );
        for p in &pins {
            if !nameable(&p.rel) {
                return Err(format!(
                    "the pin {:?} cannot be named in the manifest",
                    p.rel
                ));
            }
            out.push_str(&format!(
                "pin {} {} {}\n",
                p.kind.word(),
                p.id,
                p.rel.display()
            ));
        }
        Ok(out)
    }

    /// The body and its signature line by `signer`.
    pub fn signed_with(&self, signer: &dyn Signer) -> Result<String, String> {
        let body = self.body()?;
        let sig = signer.sign(body.as_bytes());
        Ok(format!("{body}sig {}\n", hex::encode(sig.to_bytes())))
    }

    /// The manifest of a signed `text`, its signature verified with `key`
    /// over every byte before its last line — or why not.
    pub fn verify(text: &str, key: &VerifyingKey) -> Result<Manifest, String> {
        let body_end = text
            .trim_end_matches('\n')
            .rfind('\n')
            .map(|i| i + 1)
            .ok_or("the manifest has no signature line")?;
        let (body, last) = text.split_at(body_end);
        let hex_sig = last
            .trim_end_matches('\n')
            .strip_prefix("sig ")
            .ok_or("the manifest's last line is no signature")?;
        let raw = hex::decode(hex_sig).map_err(|e| format!("the manifest's signature: {e}"))?;
        let sig =
            Signature::from_slice(&raw).map_err(|e| format!("the manifest's signature: {e}"))?;
        key.verify(body.as_bytes(), &sig)
            .map_err(|_| "the manifest's signature is not the agent key's".to_string())?;
        Self::parse(body)
    }

    /// The fields of a verified body.
    fn parse(body: &str) -> Result<Manifest, String> {
        let mut lines = body.lines();
        if lines.next() != Some(MAGIC) {
            return Err("not a handover manifest of this format".to_string());
        }
        let mut field = |name: &str| -> Result<u64, String> {
            lines
                .next()
                .and_then(|l| l.strip_prefix(name))
                .and_then(|l| l.strip_prefix(' '))
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| format!("the manifest's {name} line"))
        };
        let generation = field("generation")?;
        let stopped_boot_ns = field("stopped_boot_ns")?;
        let agent_pid = u32::try_from(field("agent_pid")?).map_err(|_| "agent_pid")?;
        let boot_id = lines
            .next()
            .and_then(|l| l.strip_prefix("boot_id "))
            .filter(|v| !v.is_empty())
            .ok_or("the manifest's boot_id line")?
            .to_string();
        let next_root = lines
            .next()
            .and_then(|l| l.strip_prefix("next_root "))
            .and_then(|v| v.split_once(' '))
            .and_then(|(d, i)| Some((d.parse::<u64>().ok()?, i.parse::<u64>().ok()?)))
            .ok_or("the manifest's next_root line")?;
        let mut pins = Vec::new();
        for l in lines {
            let mut w = l.splitn(4, ' ');
            let (Some("pin"), Some(kind), Some(id), Some(rel)) =
                (w.next(), w.next(), w.next(), w.next())
            else {
                return Err(format!("the manifest line {l:?}"));
            };
            let kind =
                ObjKind::from_word(kind).ok_or_else(|| format!("the manifest line {l:?}"))?;
            let id = id
                .parse::<u32>()
                .map_err(|_| format!("the manifest line {l:?}"))?;
            let rel = PathBuf::from(rel);
            if !nameable(&rel) {
                return Err(format!("the manifest line {l:?}"));
            }
            pins.push(PinEntry { rel, kind, id });
        }
        if generation == 0 || pins.is_empty() {
            return Err("the manifest names no window or no pin".to_string());
        }
        Ok(Manifest {
            generation,
            stopped_boot_ns,
            agent_pid,
            boot_id,
            next_root,
            pins,
        })
    }
}

/// Lot 2.4b (the old agent, before its controlled stop with successors
/// registered): the set pinned at `root`, signed and written to `path`
/// (replaced atomically, root's only, inside the state directory's dance
/// `dir`: [`write_manifest`]), its handed-over rings pinned there first
/// ([`pin_rings`]). The manifest written, or why not — then the stop is
/// refused: no handover without it.
pub fn write_for_stop(
    root: &Path,
    generation: u64,
    path: &Path,
    dir: &dyn crate::chainlog::ProtectionManager,
) -> Result<Manifest, String> {
    let signer = SIGNER
        .get()
        .ok_or("the agent's key is not held by this start: no manifest can be signed")?;
    // requirement 1: the rings first, so the manifest names them
    pin_rings(root)?;
    let pins = antitamper_bpf::held::inventory(root)
        .map_err(|e| format!("the pins of {}: {e:#}", root.display()))?;
    // fix round of #662 (F3): the successor's pin root, made now and kept
    // by this set until its successor takes it
    let next_root = make_next_root(root)?;
    let m = Manifest {
        generation,
        stopped_boot_ns: super::trusted_installer::boottime_ns(),
        agent_pid: std::process::id(),
        boot_id: boot_id()?,
        next_root,
        pins,
    };
    let text = m.signed_with(signer.as_ref())?;
    write_manifest(path, &text, dir)?;
    Ok(m)
}

/// This boot's id (`/proc/sys/kernel/random/boot_id`).
pub fn boot_id() -> Result<String, String> {
    let raw = antitamper_bpf::kernel_roots::read_all("/proc/sys/kernel/random/boot_id")
        .map_err(|e| format!("the boot id: {e}"))?;
    let id = String::from_utf8_lossy(&raw).trim().to_string();
    if id.is_empty() {
        return Err("the boot id is empty".to_string());
    }
    Ok(id)
}

/// The next root this agent made and keeps ([`make_next_root`]): its pin
/// root and the key it registered.
static NEXT_ROOT: std::sync::Mutex<Option<(PathBuf, (u64, u64))>> = std::sync::Mutex::new(None);

/// Lot 2.4b (fix round of #662, F3: the fresh root was a one-time check,
/// and between the installer's move of the pin root aside and the new
/// set's registration of its own nothing kept the name: a root watching
/// bpffs made it and pinned maps of the agent's names there, and the new
/// agent took them): the old agent, before its controlled stop, makes its
/// successor's pin root itself — `<root>-next`, created exclusively (an
/// empty one an earlier refused stop left is removed first; one holding
/// anything is set aside, never reused: [`set_aside`]) — and registers its
/// inode in its own set (no new entry, no rename or removal: outside the
/// window only the agent's family, the successor included, may pin there).
/// Fix round 2 of #662 (N2): made, protected, then proven empty on its own
/// descriptor ([`make_proven_dir`]): a map pinned there in the microseconds
/// between the `mkdir` and the protection refuses the stop (signed by the
/// handler; this agent keeps running). The installer renames it to the
/// root's name after the move; the signed manifest names its `(dev, ino)`,
/// and the new agent pins only into that directory. Lot 2.4e: registered
/// as the place of the successor's lock too ([`protect_root_in`]), so its
/// unit step makes the lock while this set still judges it.
pub fn make_next_root(root: &Path) -> Result<(u64, u64), String> {
    let protect = |key: (u64, u64)| protect_root_in(root, key);
    let release = |key: (u64, u64)| release_root_in(root, key);
    make_next_root_with(root, &protect, &release)
}

/// Lot 2.4e (a High `pin_lock_missing` at every benign upgrade: the
/// successor's unit step binds its pin root onto itself while the
/// predecessor's set is still attached, and that set judged the self-bind
/// as the lock's only at its own pin root — at the successor's it was a
/// mount below the bpffs view, refused): a pin root made for a start the
/// set pinned at `set` still judges — the next root the old agent makes
/// ([`make_next_root`]), or the root a start makes in its predecessor's set
/// ([`with_handover_set`]) — registered there as the agent's directory
/// (`PROTECTED_INODES`: an error refuses the root) and as the place of its
/// lock (`MOUNT_PROTECTED`, `common::mount_guard::MG_SUCCESSOR_ROOT`): the
/// successor's step makes the lock as its maker's own two steps while that
/// set judges it. The lock's registration failing never refuses the root
/// (a handover is worth more than the lock): said here, and the start
/// without the lock signs it as before — a degradation, then the integrity
/// round's High `pin_lock_missing`.
pub fn protect_root_in(set: &Path, key: (u64, u64)) -> Result<(), String> {
    super::filesystem::register_runtime_inodes(
        set,
        &[(key, super::filesystem::PROTECTED_DIR_FLAGS)],
    )
    .map_err(|e| format!("{e:#}"))?;
    if let Err(e) = super::mount_guard::successor_root(set, key, true) {
        tracing::warn!(
            set = %set.display(),
            dev = key.0,
            ino = key.1,
            error = %format!("{e:#}"),
            "anti-tamper handover: the pin root made for the successor is NOT the place of its \
             lock in this set: its unit step's self-bind will be refused while this set judges it \
             (the start signs the missing lock)"
        );
    }
    Ok(())
}

/// Lot 2.4e: what [`protect_root_in`] registered at `key` in the set pinned
/// at `set`, withdrawn (a root not proven, or one an earlier stop made).
pub fn release_root_in(set: &Path, key: (u64, u64)) {
    let _ = super::filesystem::release_runtime_inodes(set, &[key]);
    let _ = super::mount_guard::successor_root(set, key, false);
}

/// [`make_next_root`] with its protection (`protect`, `release`: the
/// registration of a key in the running set, and its withdrawal).
pub fn make_next_root_with(
    root: &Path,
    protect: &dyn Fn((u64, u64)) -> Result<(), String>,
    release: &dyn Fn((u64, u64)),
) -> Result<(u64, u64), String> {
    let next = antitamper_bpf::next_root_dir(root).ok_or("the pin root has no name")?;
    let earlier = NEXT_ROOT.lock().unwrap_or_else(|p| p.into_inner()).take();
    if let Some((_, key)) = earlier {
        release(key);
    }
    match std::fs::remove_dir(&next) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        // fix round 2 of #662 (N2): one holding anything (a refused stop's,
        // populated before its protection) is never reused: set aside
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
            set_aside(&next, root).map_err(|why| {
                format!(
                    "{} holds entries this stop did not make: {why}",
                    next.display()
                )
            })?;
        }
        Err(e) => {
            return Err(format!(
                "{} is there and cannot be removed ({e}): not made by this stop",
                next.display()
            ));
        }
    }
    let key = make_proven_dir(&next, protect, release).map_err(|e| match e {
        MadeDir::Exists => format!(
            "{} was made by another between its removal and this stop's mkdir: not used",
            next.display()
        ),
        MadeDir::Refused(why) => why,
    })?;
    *NEXT_ROOT.lock().unwrap_or_else(|p| p.into_inner()) = Some((root.to_path_buf(), key));
    Ok(key)
}

/// Why [`make_proven_dir`] made no directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MadeDir {
    /// Something is at the path already (a directory another made there:
    /// never reused).
    Exists,
    /// Made but not proven this start's own (released), or not made.
    Refused(String),
}

/// Lot 2.4b (fix round 2 of #662, N2 and N3: a directory the agent made
/// was trusted from its `mkdir` on, and a map another root pinned there in
/// the microseconds before its protection was reused): the directory at
/// `path` made exclusively (0700) and proven this start's own before
/// anything is pinned there —
/// 1. made (something there already: [`MadeDir::Exists`]);
/// 2. opened (`O_DIRECTORY | O_NOFOLLOW`), its key read from that
///    descriptor: a directory of its parent's file system (a mount put on
///    it is not);
/// 3. protected (`protect`: its key registered in a running set — from then
///    on only the agent's family makes an entry there);
/// 4. then found empty ON THAT DESCRIPTOR (an entry being made when the
///    protection came holds the directory's lock until it can be listed:
///    the listing sees it) and `path` still naming it.
///
/// Step 4 failing releases the protection (`release`) and refuses it.
pub fn make_proven_dir(
    path: &Path,
    protect: &dyn Fn((u64, u64)) -> Result<(), String>,
    release: &dyn Fn((u64, u64)),
) -> Result<(u64, u64), MadeDir> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let refused = MadeDir::Refused;
    let parent = path
        .parent()
        .ok_or_else(|| refused(format!("{} has no parent", path.display())))?;
    let pdev = antitamper_bpf::kernel_roots::symlink_metadata(parent)
        .map_err(|e| refused(format!("{}: {e}", parent.display())))?
        .dev();
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(MadeDir::Exists),
        Err(e) => return Err(refused(format!("making {}: {e}", path.display()))),
    }
    let dir = antitamper_bpf::kernel_roots::open(
        path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
    )
    .map_err(|e| refused(format!("opening {}: {e}", path.display())))?;
    let m = dir
        .metadata()
        .map_err(|e| refused(format!("{}: {e}", path.display())))?;
    if !m.is_dir() || m.dev() != pdev {
        return Err(refused(format!(
            "{} is not a directory of its parent's file system: not used",
            path.display()
        )));
    }
    let key = (super::filesystem::stat_dev_to_kernel_dev(m.dev()), m.ino());
    protect(key).map_err(|e| refused(format!("protecting {}: {e}", path.display())))?;
    let proven = (|| {
        let names = antitamper_bpf::kernel_roots::names_in(&dir, 8)
            .map_err(|e| format!("listing {}: {e}", path.display()))?;
        if !names.is_empty() {
            return Err(format!(
                "{} holds {} made before its protection ({}): never used",
                path.display(),
                if names.len() == 1 {
                    "an entry"
                } else {
                    "entries"
                },
                names
                    .iter()
                    .map(|n| n.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let now = antitamper_bpf::kernel_roots::symlink_metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if (
            super::filesystem::stat_dev_to_kernel_dev(now.dev()),
            now.ino(),
        ) != key
        {
            return Err(format!(
                "{} no longer names the directory this start made",
                path.display()
            ));
        }
        Ok(())
    })();
    if let Err(why) = proven {
        release(key);
        return Err(refused(why));
    }
    Ok(key)
}

/// Lot 2.4b (fix round 2 of #662): the directory at `path` renamed aside
/// beside `root` (`<root>-taken-<boot ns>`: its entries stay, still pinned,
/// each a signed `foreign_pin` of the census; never reused nor removed by
/// the agent). Where it went.
pub fn set_aside(path: &Path, root: &Path) -> Result<PathBuf, String> {
    let mut n = root.file_name().unwrap_or_default().to_os_string();
    n.push(format!(
        "-taken-{}",
        super::trusted_installer::boottime_ns()
    ));
    let aside = root.with_file_name(n);
    std::fs::rename(path, &aside).map_err(|e| format!("{} NOT set aside ({e})", path.display()))?;
    Ok(aside)
}

/// Lot 2.4b (lab round 4, H1: every first upgrade of an agent's process
/// was refused, "writing /var/lib/northnarrow/handover.manifest: Operation
/// not permitted"): the manifest `text` written at `path`, replaced
/// atomically, root's only — inside `dir`'s dance. The state directory is
/// `chattr +i` from each start on, and `+i` refuses a new entry (the
/// temporary file, the rename over the name) to everyone, the agent
/// included: a plain write passed only after a rolled-back upgrade, whose
/// restore lifts the flag for good while the agent keeps running.
pub fn write_manifest(
    path: &Path,
    text: &str,
    dir: &dyn crate::chainlog::ProtectionManager,
) -> Result<(), String> {
    dir.with_mutable_dir(&mut || {
        antitamper_bpf::atomic_file::replace(path, text.as_bytes(), 0o600)
            .map_err(anyhow::Error::from)
    })
    .map_err(|e| format!("writing {}: {e:#}", path.display()))
}

/// Lot 2.4b (lab round 4, H1): the manifest at `path` removed — inside
/// `dir`'s dance, as [`write_manifest`] writes it (`+i` refuses the unlink
/// too: a released or refused handover left its manifest behind, and the
/// next upgrade's rename over it was refused). True when one was there.
pub fn remove_manifest(
    path: &Path,
    dir: &dyn crate::chainlog::ProtectionManager,
) -> Result<bool, String> {
    match antitamper_bpf::kernel_roots::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    dir.with_mutable_dir(&mut || match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    })
    .map(|()| true)
    .map_err(|e| format!("removing {}: {e:#}", path.display()))
}

/// Lot 2.4b (the new agent): the manifest at `path`, read without
/// following a symbolic link, root's only, verified with `key` — or why
/// not (then nothing is adopted: the predecessor's set stays).
pub fn read_verified(path: &Path, key: &VerifyingKey) -> Result<Manifest, String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let mut f = antitamper_bpf::kernel_roots::open(
        path,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.file_type().is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 {
        return Err(format!("{} is not root's own regular file", path.display()));
    }
    let mut text = String::new();
    (&mut f)
        .take(MANIFEST_MAX_BYTES)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Manifest::verify(&text, key)
}

// ── The new agent's side (lot 2.4b, B4 and the requirements 1 and 5) ────

/// Where the new agent says how far the handover went — `install.sh
/// --upgrade` waits on it (its runtime directory: gone at a reboot, as the
/// handover's set is).
pub const STATE_PATH: &str = "/run/northnarrow/handover.state";

/// The predecessor's rings an upgrade hands over ([`pin_rings`]): the deny
/// hooks' records (`FS_PROTECT_EVENTS`), the BPF guard's
/// (`BPF_SYSCALL_EVENTS`) and the window's (`WINDOW_EVENTS`). Their pins
/// are named `ring_<NAME>` in the pin root, so the manifest lists them.
pub const HANDOVER_RINGS: [&str; 3] = ["FS_PROTECT_EVENTS", "BPF_SYSCALL_EVENTS", "WINDOW_EVENTS"];

/// The prefix of a ring's pin.
pub const RING_PIN_PREFIX: &str = "ring_";

/// How many of the predecessor's records of each ring are signed one by
/// one; the rest are coalesced in the signed summary ([`DrainSummary`]).
/// Per ring (the fix round's lab, 6.8: a foreign `bpftool` listing every
/// 300 ms filled a shared budget with the BPF guard's records, and the deny
/// hooks' refusals of the same handover were only counted).
pub const DRAIN_SIGNED_MAX: u64 = 256;

/// This start's rings an upgrade hands over, by name: a duplicate of the
/// load's own descriptor of each (`bpf_defense::BpfGuard::
/// remember_loaded_maps`). Lab round 1 of lot 2.4b: a handle taken again
/// by id at the stop (`BPF_MAP_GET_FD_BY_ID`) was refused on 5.15 and 6.8,
/// and every stop with successors was refused with it.
static RING_FDS: std::sync::Mutex<Vec<(String, std::os::fd::OwnedFd)>> =
    std::sync::Mutex::new(Vec::new());

/// Keep a duplicate of the descriptor `fd` of a loaded map, if it is one
/// of [`HANDOVER_RINGS`] (the latest load's replaces an earlier one's).
pub fn remember_ring(name: &str, fd: std::os::fd::BorrowedFd<'_>) -> Result<(), String> {
    if !HANDOVER_RINGS.contains(&name) {
        return Ok(());
    }
    let own = fd
        .try_clone_to_owned()
        .map_err(|e| format!("the ring {name}: its descriptor not kept: {e}"))?;
    let mut fds = RING_FDS.lock().unwrap_or_else(|p| p.into_inner());
    fds.retain(|(n, _)| n != name);
    fds.push((name.to_string(), own));
    Ok(())
}

/// The names of the rings kept for a handover ([`remember_ring`]).
pub fn rings_kept() -> Vec<String> {
    RING_FDS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .map(|(n, _)| n.clone())
        .collect()
}

/// The pin of the ring `name` in `root`.
pub fn ring_pin(root: &Path, name: &str) -> PathBuf {
    root.join(format!("{RING_PIN_PREFIX}{name}"))
}

/// Lot 2.4b (requirement 1, the old agent before its stop): pin each of
/// its handed-over rings by id in `root` (a pin there already is replaced:
/// a restart's), so the manifest names them and the successor drains what
/// the old set's hooks record until it releases them. Each ring not pinned
/// is said; none known (`RING_FDS` empty) is an error — no handover would
/// keep the records.
pub fn pin_rings(root: &Path) -> Result<Vec<String>, String> {
    use std::os::fd::AsFd;
    let fds = RING_FDS.lock().unwrap_or_else(|p| p.into_inner());
    if fds.is_empty() {
        return Err("no ring of this start is known: its records would be lost".to_string());
    }
    let mut pinned = Vec::new();
    for (name, fd) in fds.iter() {
        let path = ring_pin(root, name);
        let _ = std::fs::remove_file(&path);
        antitamper_bpf::held::pin_map_fd(fd.as_fd(), &path)
            .map_err(|e| format!("pinning the ring {name}: {e:#}"))?;
        pinned.push(name.clone());
    }
    Ok(pinned)
}

/// How far the handover went ([`STATE_PATH`]): signed with the agent's
/// key and bound to the window and the boot (the fix round of #662, F4:
/// `nn_proto::handover_state`).
pub use nn_proto::handover_state::State;

/// Write `state` to `path` (replaced atomically, root-readable): signed
/// with the agent's key (the start's, [`install_signer`]) and bound to this
/// boot — the installer reads it only through `nn-admin handover-state`,
/// which verifies both and the window's generation. No key held: not
/// written (the installer's `unknown`: the old set stays).
pub fn write_state(path: &Path, state: &State) -> Result<(), String> {
    let signer = SIGNER
        .get()
        .ok_or("the agent's key is not held by this start: the state cannot be signed")?;
    write_state_signed(path, state, signer.as_ref(), &boot_id()?)
}

/// [`write_state`] with `signer` and the boot `boot`.
pub fn write_state_signed(
    path: &Path,
    state: &State,
    signer: &dyn Signer,
    boot: &str,
) -> Result<(), String> {
    let text = state.signed_with(boot, |m| signer.sign(m))?;
    antitamper_bpf::atomic_file::replace(path, text.as_bytes(), 0o644)
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

/// The adopted pins of the pending handover (absolute paths): the census
/// reports them as the predecessor's, not as foreign.
static ADOPTED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Note the pins this start adopted ([`antitamper_bpf::held::Predecessor::adopted`]).
pub fn note_adopted(paths: &[PathBuf]) {
    *ADOPTED.lock().unwrap_or_else(|p| p.into_inner()) = paths.to_vec();
}

/// Whether `path` is one of the adopted pins.
pub fn is_adopted(path: &Path) -> bool {
    ADOPTED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .any(|p| p == path)
}

/// Forget the adopted pins (released).
pub fn forget_adopted() {
    ADOPTED.lock().unwrap_or_else(|p| p.into_inner()).clear();
}

/// Every non-directory entry below `root` (relative), at most
/// [`FRESH_WALK_MAX`] — `Err` when `root` cannot be read.
fn entries_below(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d)? {
            let e = e?;
            let t = e.file_type()?;
            if t.is_dir() {
                dirs.push(e.path());
            } else {
                out.push(e.path());
            }
            if out.len() >= FRESH_WALK_MAX {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

/// The most entries [`entries_below`] reads.
const FRESH_WALK_MAX: usize = 4096;

/// Fix round of #662: a manifest of this boot only.
fn this_boot(m: &Manifest) -> Result<(), String> {
    let now = boot_id()?;
    if m.boot_id != now {
        return Err(format!(
            "its manifest is another boot's ({}, this boot {now}): no handover of this one",
            m.boot_id
        ));
    }
    Ok(())
}

/// Lot 2.4b (fix round of #662, F3: requirement 4, "the new root fresh",
/// was a one-time look at the root, and a state file any root could write
/// made a planted root "this handover's own"): with a handover pending,
/// this start pins only into the directory its predecessor made for it
/// ([`make_next_root`], kept by the predecessor's set: only the agent's
/// family and the window's members make entries there) — `root` must be
/// that directory, by the `(dev, ino)` the signed manifest names. What
/// this start or an earlier start of the same handover (a crash's) pinned
/// there is its own. Any other directory at that name is not reused.
pub fn the_next_root(root: &Path, m: &Manifest) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = antitamper_bpf::kernel_roots::symlink_metadata(root).map_err(|e| {
        format!(
            "{}: {e} — not the pin root the predecessor made for this handover",
            root.display()
        )
    })?;
    let key = (
        super::filesystem::stat_dev_to_kernel_dev(meta.dev()),
        meta.ino(),
    );
    if !meta.is_dir() || key != m.next_root {
        return Err(format!(
            "{} ({}:{}) is not the pin root the predecessor made for this handover ({}:{}): its \
             maps are never reused",
            root.display(),
            key.0,
            key.1,
            m.next_root.0,
            m.next_root.1
        ));
    }
    Ok(())
}

/// Lot 2.4b (fix round of #662, F3): the pin root's name taken by a
/// directory this start may not reuse — renamed aside (`<root>-taken-<boot
/// ns>`: its entries stay, still pinned, each a signed `foreign_pin` of the
/// census), then the name made again: fix round 2 of #662 (N3), made,
/// protected in the handover's set (`proof.protect`) and proven empty on its
/// descriptor ([`make_proven_dir`]) — a directory made or populated there in
/// between is set aside too, three times at most. `Ok` what was done (the
/// root proven this start's), `Err` what was done when no root could be
/// proven: then the handover's set is never adopted nor released on it,
/// and the start goes on as a plain start does, signed High (fix round 3
/// of #662: a refused start left the host without a supervisor). Fix round
/// 4 (P2-A: the directory the third try found filled stayed at the name,
/// and the load reused the maps pinned in it): what the last try left at
/// the name is set aside too, so the load meets an absent name — only a
/// rename refused leaves it there, said.
pub fn take_back_root(root: &Path, proof: &RootProof<'_>) -> Result<String, String> {
    let mut said = Vec::new();
    for _ in 0..3 {
        if antitamper_bpf::kernel_roots::symlink_metadata(root).is_ok() {
            match set_aside(root, root) {
                Ok(aside) => said.push(format!("set aside to {}", aside.display())),
                Err(why) => {
                    said.push(format!("{why}: the load meets what is at the name"));
                    return Err(said.join(", "));
                }
            }
        }
        match make_proven_dir(root, proof.protect, proof.release) {
            Ok(_) => {
                said.push(format!(
                    "{} made again, protected in the handover's set and empty",
                    root.display()
                ));
                return Ok(said.join(", "));
            }
            Err(MadeDir::Exists) => continue,
            Err(MadeDir::Refused(why)) => said.push(why),
        }
    }
    said.push(format!(
        "{} kept being made or filled by another: no pin root this start can prove its own",
        root.display()
    ));
    // fix round 4 of #662 (P2-A): never loaded on — its maps are not this
    // start's to reuse
    if antitamper_bpf::kernel_roots::symlink_metadata(root).is_ok() {
        match set_aside(root, root) {
            Ok(aside) => said.push(format!(
                "the last one set aside to {} too: the load meets an absent name",
                aside.display()
            )),
            Err(why) => said.push(format!("{why}: the load meets what is at the name")),
        }
    }
    Err(said.join(", "))
}

/// Lot 2.4b (fix round 2 of #662, N3 and N4): how a start with a handover
/// directory it did not take proves the pin root its own — with the
/// handover's set, the one enforcing while it loads.
pub struct RootProof<'a> {
    /// Whether a key is a protected directory of that set (its
    /// `PROTECTED_INODES`, which only the agent's family writes): the
    /// predecessor's next root, or the root an earlier start made and
    /// protected there (N4: kept, not set aside again at each restart).
    pub ours: &'a dyn Fn((u64, u64)) -> bool,
    /// A fresh root's key registered in that set.
    pub protect: &'a dyn Fn((u64, u64)) -> Result<(), String>,
    /// That registration withdrawn (a fresh root not proven).
    pub release: &'a dyn Fn((u64, u64)),
}

/// Lot 2.4b (fix round 2 of #662, N3 and N4): `f` given the proof of the
/// handover's set pinned in `dir` (its `PROTECTED_INODES`): a directory of
/// it is a key there with `FS_PROTECT_NOCREATE`; a fresh root is
/// registered there with the agent's directory flags — and, lot 2.4e, as
/// the place of this start's lock ([`protect_root_in`]).
pub fn with_handover_set<R>(dir: &Path, f: impl FnOnce(&RootProof<'_>) -> R) -> R {
    let ours = |(dev, ino): (u64, u64)| {
        super::filesystem::ProtectedInodesHandle::open(dir)
            .ok()
            .and_then(|h| h.flags(common::wire::InodeKey { dev, ino }))
            .is_some_and(|f| f & common::wire::FS_PROTECT_NOCREATE != 0)
    };
    // lot 2.4e: and the place of this start's lock in that set
    let protect = |key: (u64, u64)| protect_root_in(dir, key);
    let release = |key: (u64, u64)| release_root_in(dir, key);
    f(&RootProof {
        ours: &ours,
        protect: &protect,
        release: &release,
    })
}

/// Lot 2.4b (fix round 2 of #662, N3 and N4): the pin root of a start that
/// does not find the predecessor's next root — kept when it is a protected
/// directory of the handover's set (`proof.ours`), else set aside and made
/// again proven ([`take_back_root`]). `(what was done, unproven)`: with a
/// verified manifest a proven root adopts the predecessor (fix round 3),
/// else both go in the [`Leftover`].
fn prove_root(root: &Path, proof: &RootProof<'_>) -> (Option<String>, Option<String>) {
    use std::os::unix::fs::MetadataExt;
    if let Ok(m) = antitamper_bpf::kernel_roots::symlink_metadata(root) {
        let key = (super::filesystem::stat_dev_to_kernel_dev(m.dev()), m.ino());
        if m.is_dir() && (proof.ours)(key) {
            return (None, None);
        }
    }
    match take_back_root(root, proof) {
        Ok(done) => (Some(done), None),
        Err(done) => (Some(done.clone()), Some(done)),
    }
}

/// Lot 2.4b (a start that cannot prove itself while a handover is
/// pending): unlink every pin below `root`, this start's own set — its
/// links detach when the process exits, the predecessor's set keeps
/// enforcing alone. The directories stay (the lock is the unit's; the
/// installer removes them). How many were unlinked, and what was left.
pub fn drop_own_pins(root: &Path) -> (usize, Vec<String>) {
    let mut left = Vec::new();
    let mut n = 0;
    match entries_below(root) {
        Ok(entries) => {
            for e in entries {
                match std::fs::remove_file(&e) {
                    Ok(()) => n += 1,
                    Err(err) => left.push(format!("{}: {err}", e.display())),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => left.push(format!("{}: {e}", root.display())),
    }
    (n, left)
}

// ── A set of the handover never locks out the agent's watchdog ─────────

/// How often [`spawn_handover_family`] looks for the watchdog this start's
/// own set admitted.
pub const HANDOVER_FAMILY_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

/// Lot 2.4b (fix round 3 of #662, HGB: the leftover set kept attached
/// beside the restored agent's refused its watchdog — `stat
/// /proc/<agent>/exe` EPERM, the witness chain EPERM, the watchdog's exit
/// 11, ROLLBACK INCOMPLETE, then no supervisor). Why: the agent registers
/// itself in the handover's set at its start (its pid protected there, its
/// files that set's to guard), the watchdog only in the agent's own root —
/// in the handover's set it is an outsider, kept from the agent it
/// supervises. What the family thread does this round ([`FamilyStep`]):
/// - with no watchdog made family there (`done` `None`): the holder of the
///   watchdog's role in this start's OWN set (`slot`: only a process that
///   set's guard admitted claims it), running the watchdog binary this
///   agent verifies (`ours`) — and (fix round 4 of #662, P3-B) still the
///   holder when the slot is read again after that check: the role's exit
///   vacates the slot before its pid can be freed, so an unchanged slot
///   says the binary check was on that holder, not on a recycled pid;
/// - with one made family (`done`): evicted (fix round 4, P3-B: an exited
///   watchdog stayed exempt there until the next was admitted, a recycled
///   pid with it) once the slot no longer names it — vacated, empty or
///   another pid — or it no longer runs the binary. An unread slot changes
///   nothing.
///
/// `None`: nothing to do.
pub fn handover_family_step(
    slot: impl Fn() -> Option<u32>,
    done: Option<u32>,
    ours: impl Fn(u32) -> bool,
) -> Option<FamilyStep> {
    let held = |s: Option<u32>| s.filter(|&p| p != 0 && p != antitamper_bpf::ROLE_VACATED);
    if let Some(d) = done {
        let now = slot()?;
        return (held(Some(now)) != Some(d) || !ours(d)).then_some(FamilyStep::Evict(d));
    }
    let p = held(slot())?;
    (ours(p) && held(slot()) == Some(p)).then_some(FamilyStep::Admit(p))
}

/// What [`handover_family_step`] decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyStep {
    /// The watchdog made family in the handover's set.
    Admit(u32),
    /// The one made family there evicted (it no longer holds the role).
    Evict(u32),
}

/// The watchdog `pid` made family in the set pinned at `dir`: in its
/// `PROTECTED_PIDS` (the family's exemption: the agent's `/proc`, its
/// signals), in its watchdog role slot, the set's role-only inodes
/// withdrawn (its roles are by its own binaries: the watchdog's chain stays
/// the watchdog's by this start's set). How many were withdrawn.
fn family_in(dir: &Path, pid: u32) -> Result<usize, String> {
    super::register_protected_pid(Some(dir), pid).map_err(|e| format!("{e:#}"))?;
    let _ = super::claim_watchdog_role(Some(dir), pid);
    antitamper_bpf::withdraw_role_inodes(dir).map_err(|e| format!("{e:#}"))
}

/// Fix round 4 of #662 (P3-C): the op of the family thread's signed
/// records — `admitted` (the watchdog made family in a set of the
/// handover), `refused` (that failed: once per pid), `evicted` (the one
/// made family there no longer holds the role), `lost` (records not kept
/// before the audit log was open).
pub const HANDOVER_FAMILY_OP: &str = "upgrade_handover_family";

/// The most records [`FamilySink`] keeps before the audit log is open (the
/// rest counted).
pub const FAMILY_PENDING_MAX: usize = 32;

/// A record of the family thread signed (`result`, its fields).
pub type FamilySign = Box<dyn Fn(&'static str, serde_json::Value) + Send>;

enum FamilyLog {
    Pending(Vec<(&'static str, serde_json::Value)>, usize),
    Open(FamilySign),
}

/// Fix round 4 of #662 (P3-C: the admission was a journal line only — the
/// HOL and HGB gaps were not attributable in the signed chain): where the
/// family thread's records go — a handle the attach makes and hands on to
/// the start's phase that opens the audit log ([`open_family_log`]). The
/// thread starts with the attach, before the audit log is open: its
/// records are kept ([`FAMILY_PENDING_MAX`], the rest counted) and signed
/// in their order once it is ([`FamilySink::open`]), every later one at
/// once.
pub struct FamilySink(std::sync::Mutex<FamilyLog>);

impl FamilySink {
    /// Nothing signed yet.
    pub const fn new() -> FamilySink {
        FamilySink(std::sync::Mutex::new(FamilyLog::Pending(Vec::new(), 0)))
    }

    /// A record: signed when the sink is open, kept until then.
    pub fn record(&self, result: &'static str, fields: serde_json::Value) {
        let mut log = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &mut *log {
            FamilyLog::Open(sign) => sign(result, fields),
            FamilyLog::Pending(kept, _) if kept.len() < FAMILY_PENDING_MAX => {
                kept.push((result, fields));
            }
            FamilyLog::Pending(_, lost) => *lost += 1,
        }
    }

    /// The sink opened on `sign`: what was kept signed first, in order, and
    /// how many were not kept (one `lost` record). Opened once: a second
    /// call keeps the first `sign`.
    pub fn open(&self, sign: FamilySign) {
        let mut log = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let FamilyLog::Pending(kept, lost) = &mut *log else {
            return;
        };
        for (result, fields) in kept.drain(..) {
            sign(result, fields);
        }
        if *lost > 0 {
            sign("lost", serde_json::json!({ "records_not_kept": *lost }));
        }
        *log = FamilyLog::Open(sign);
    }
}

impl Default for FamilySink {
    fn default() -> Self {
        FamilySink::new()
    }
}

/// Fix round 4 of #662 (P3-C): the family thread's records (`sink`)
/// signed into the agent's audit log from now on — the ones kept until it
/// opened first (`None`: a start without one, `NN_AUDIT_ALLOW_UNWRITABLE`
/// — the journal only).
pub fn open_family_log(
    sink: &FamilySink,
    log: Option<Arc<parking_lot::Mutex<crate::audit::AuditLog>>>,
) {
    sink.open(Box::new(move |result, fields| match &log {
        Some(l) => sign(l, HANDOVER_FAMILY_OP, result, fields),
        None => tracing::warn!(
            result,
            record = %fields,
            "anti-tamper handover: no audit log — a family record in the journal only"
        ),
    }));
}

/// Lot 2.8i (the lab of #689, round 2): said by this start's release of
/// the predecessor's set before its first unlink ([`ReleaseBegun::mark`]):
/// the family thread then admits no more there, and an admission that
/// failed because the set's pins were going is not a refusal (no record).
/// A handle handed on (no static): the start makes it, the family thread
/// and the release hold it.
#[derive(Debug, Default)]
pub struct ReleaseBegun(std::sync::atomic::AtomicBool);

impl ReleaseBegun {
    /// Not begun.
    pub fn new() -> ReleaseBegun {
        ReleaseBegun::default()
    }

    /// The release begins (before its first unlink).
    pub fn mark(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the release began.
    pub fn begun(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Lot 2.8i (the lab of #689, round 2: a watchdog started while this start
/// released the predecessor's set was signed `refused` there — its
/// `PROTECTED_PIDS` already unlinked, the directory not yet): what the
/// family thread does with an admission of `p` that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyFailure {
    /// Signed `refused` (once per pid).
    Sign,
    /// Already signed for this pid: retried in silence.
    Quiet,
    /// The set is being released: no refusal, the thread ends.
    Stop,
}

/// [`FamilyFailure`] for an admission of `p` that failed: `releasing`, the
/// release begun ([`ReleaseBegun`]); `failed`, the pid already signed.
pub fn family_failure(releasing: bool, failed: Option<u32>, p: u32) -> FamilyFailure {
    if releasing {
        FamilyFailure::Stop
    } else if failed == Some(p) {
        FamilyFailure::Quiet
    } else {
        FamilyFailure::Sign
    }
}

/// Lot 2.4b (fix round 3 of #662, HGB; the coordinator's rule "an orphaned
/// set never locks out our own watchdog or agent"): while the handover's
/// directory `dir` holds a set attached beside this start's own (pinned at
/// `root`) — adopted until the proof, or a leftover until the installer's
/// window removes it — the watchdog this start's set admitted (its role
/// slot, its binary `watchdog`) is made family there too, at once and at
/// each of its restarts, and evicted there once it no longer holds the
/// role ([`handover_family_step`]); each step signed (fix round 4, P3-C:
/// [`HANDOVER_FAMILY_OP`] through `sink`, with the milliseconds since the
/// attach). Nothing of that set is released or trusted here: it only stops
/// refusing the agent's own. The thread ends with the directory.
pub fn spawn_handover_family(
    root: PathBuf,
    dir: PathBuf,
    watchdog: Option<super::ExeIdentity>,
    sink: Arc<FamilySink>,
    release: Arc<ReleaseBegun>,
) {
    let spawned = std::thread::Builder::new()
        .name("nn-handover-fam".into())
        .spawn(move || {
            // the core's set (a map of the handover's set written: the
            // core's work, no role's)
            crate::caps::restore_core();
            let attached = std::time::Instant::now();
            let mut done: Option<u32> = None;
            let mut failed: Option<u32> = None;
            while !release.begun()
                && antitamper_bpf::kernel_roots::symlink_metadata(&dir).is_ok_and(|m| m.is_dir())
            {
                let slot = || {
                    antitamper_bpf::role_slot(&root, antitamper_bpf::ROLE_SLOT_WATCHDOG).ok()
                };
                let ours = |p: u32| {
                    watchdog.is_some() && super::ExeIdentity::of_process(p) == watchdog
                };
                let ms = u64::try_from(attached.elapsed().as_millis()).unwrap_or(u64::MAX);
                let set = dir.display().to_string();
                match handover_family_step(slot, done, ours) {
                    Some(FamilyStep::Evict(p)) => {
                        let evicted = super::evict_protected_pid(Some(&dir), p)
                            .map_err(|e| format!("{e:#}"));
                        tracing::info!(watchdog_pid = p, dir = %set, ok = evicted.is_ok(), "anti-tamper handover: the watchdog made family in the handover's set no longer holds its role — evicted there");
                        sink.record(
                            "evicted",
                            serde_json::json!({
                                "watchdog_pid": p,
                                "set": set,
                                "error": evicted.err(),
                                "ms_since_attach": ms,
                            }),
                        );
                        done = None;
                        // its successor looked for at once
                        continue;
                    }
                    Some(FamilyStep::Admit(p)) => match family_in(&dir, p) {
                        Ok(withdrawn) => {
                            tracing::info!(
                                watchdog_pid = p,
                                dir = %set,
                                role_inodes_withdrawn = withdrawn,
                                "anti-tamper handover: the watchdog this start verified made family in the handover's set (it no longer refuses it)"
                            );
                            sink.record(
                                "admitted",
                                serde_json::json!({
                                    "watchdog_pid": p,
                                    "set": set,
                                    "role_inodes_withdrawn": withdrawn,
                                    "ms_since_attach": ms,
                                }),
                            );
                            done = Some(p);
                        }
                        Err(why) => match family_failure(release.begun(), failed, p) {
                            FamilyFailure::Sign => {
                                tracing::warn!(watchdog_pid = p, dir = %set, error = %why, "anti-tamper handover: the watchdog NOT made family in the handover's set (retried)");
                                sink.record(
                                    "refused",
                                    serde_json::json!({
                                        "watchdog_pid": p,
                                        "set": set,
                                        "error": why,
                                        "ms_since_attach": ms,
                                    }),
                                );
                                failed = Some(p);
                            }
                            FamilyFailure::Quiet => {}
                            FamilyFailure::Stop => {
                                tracing::info!(watchdog_pid = p, dir = %set, error = %why, "anti-tamper handover: the predecessor's set is being released — the watchdog not made family there (nothing to admit into)");
                                break;
                            }
                        },
                    },
                    None => {}
                }
                std::thread::sleep(HANDOVER_FAMILY_EVERY);
            }
        });
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "anti-tamper handover: the family thread did not start");
    }
}

// ── A leftover never blocks protection (lot 2.4b, the coordinator's rule) ──

/// The `integrity_drift` kind (High, signed) of a handover directory a
/// start did not take: its manifest missing, invalid or not verified, its
/// new root not fresh, or its adoption failed. Its pins are foreign (the
/// census signs each), never adopted, never released by the agent; the
/// installer's purge path and `uninstall.sh` remove it inside their window.
pub const HANDOVER_LEFTOVER_KIND: &str = "upgrade_handover_leftover";

/// Fix round 3 of #662 (HGB): the `integrity_drift` kind (High, signed)
/// of a handover adopted on a pin root that was not the predecessor's next
/// root but one this start proved its own (the name taken by another
/// directory, set aside: its entries foreign, signed by the census).
pub const HANDOVER_ROOT_TAKEN_KIND: &str = "upgrade_handover_root_taken";

/// Fix round 4 of #662 (P2-A): the `integrity_drift` kind (High, signed,
/// an event) of a start that could prove no pin root its own after an
/// upgrade's handover ([`Leftover::root_unproven`]): what was at the name
/// set aside, the handover's set kept, the start loading at the name as a
/// plain start does ([`Leftover::unproven_detail`]).
pub const HANDOVER_ROOT_UNPROVEN_KIND: &str = "upgrade_handover_root_unproven";

/// The most entries a [`Leftover`] names (the rest counted).
pub const LEFTOVER_NAMED_MAX: usize = 64;

/// A handover directory this start did not take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leftover {
    /// The window's generation its verified manifest named (0: none did).
    pub generation: u64,
    /// Why it was not taken.
    pub why: String,
    /// Its entries (relative), at most [`LEFTOVER_NAMED_MAX`].
    pub entries: Vec<String>,
    /// How many entries it holds (all of them).
    pub total: usize,
    /// Fix round of #662 (F3): the pin root's name was taken by a directory
    /// the predecessor did not make — what [`take_back_root`] did.
    pub root_set_aside: Option<String>,
    /// Fix round 2 of #662 (N3): no pin root this start could prove its
    /// own (why). Fix round 3 (the coordinator's rule, HGB: a start refused
    /// there left the host with no supervisor): the start is never refused
    /// for it — it loads as a plain start does, signed High, and the
    /// handover's set is not adopted (never released on a root unproven).
    pub root_unproven: Option<String>,
}

impl Leftover {
    /// The leftover at `dir`: its entries read now.
    pub fn at(dir: &Path, generation: u64, why: String) -> Leftover {
        let found = entries_below(dir).unwrap_or_default();
        let entries = found
            .iter()
            .take(LEFTOVER_NAMED_MAX)
            .map(|p| p.strip_prefix(dir).unwrap_or(p).display().to_string())
            .collect();
        Leftover {
            generation,
            why,
            entries,
            total: found.len(),
            root_set_aside: None,
            root_unproven: None,
        }
    }

    /// Its signed finding's detail.
    pub fn detail(&self, dir: &Path) -> String {
        format!(
            "{} left by an upgrade, not taken ({}): {} entr{} foreign ({}{}) — never adopted, \
             never released by the agent; this start enforces alone on its own pin root, the \
             installer's purge path or uninstall.sh removes it",
            dir.display(),
            self.why,
            self.total,
            if self.total == 1 { "y" } else { "ies" },
            self.entries.join(", "),
            if self.total > self.entries.len() {
                ", …"
            } else {
                ""
            },
        ) + &match (&self.root_unproven, &self.root_set_aside) {
            (Some(r), _) => format!(
                "; UNPROVEN: no pin root this start could prove its own ({r}) — what it found at the \
                 name set aside unless a rename was refused (said), it loads at the name as a \
                 plain start does, the census vouching only for what it pins; never refused for it (signed \
                 apart, {HANDOVER_ROOT_UNPROVEN_KIND})"
            ),
            (None, Some(a)) => format!(
                "; the pin root's name was taken by a directory this start could not prove its \
                 own: {a}"
            ),
            (None, None) => String::new(),
        }
    }

    /// Fix round 4 of #662 (P2-A): the detail of the High
    /// [`HANDOVER_ROOT_UNPROVEN_KIND`] finding — `None` when a root was
    /// proven. What holds then: the directories found at the name set aside
    /// (each entry a foreign pin of the census, never reused) unless a
    /// rename was refused (said in `what`); the handover's set kept,
    /// neither adopted nor released; this start pinning at the canonical
    /// name, which its set does not protect until its load is done.
    pub fn unproven_detail(&self) -> Option<String> {
        let what = self.root_unproven.as_ref()?;
        Some(format!(
            "an upgrade's handover left no pin root this start could prove its own: {what} — the \
             handover's set kept (never adopted nor released); this start pins at the canonical \
             name as a plain start does: a map pinned there by name before its load could be \
             reused (a unique root made and swapped into the name is lot 2.4c's)"
        ))
    }
}

/// What a start makes of a pending handover directory.
#[derive(Debug)]
pub enum Taken<P> {
    /// Its signed manifest verified, the new root fresh, the predecessor
    /// adopted per the manifest.
    Adopted {
        /// The verified manifest.
        manifest: Manifest,
        /// What `adopt` made of it.
        predecessor: P,
        /// Fix round 3 of #662 (HGB): the pin root was not the one the
        /// predecessor made ([`the_next_root`]) but one this start proved its
        /// own ([`prove_root`]) — why, and what was done (signed High,
        /// [`HANDOVER_ROOT_TAKEN_KIND`]). `None`: the predecessor's.
        root_taken: Option<String>,
    },
    /// Not taken: this start goes on alone on its own root.
    Leftover(Leftover),
}

/// Lot 2.4b (the coordinator's rule: a leftover `-handover` never blocks
/// protection): the handover directory `dir` taken — the manifest at
/// `manifest_path` verified with `key` (`Ok(None)`: no key) and of this
/// boot, the pin root `root` the directory its predecessor made for it
/// ([`the_next_root`]; another one is set aside and the name made again:
/// [`take_back_root`]), then `adopt` (the predecessor's pins per the
/// manifest), in that order. Any step failing makes it a [`Leftover`] —
/// nothing of `dir` adopted, nothing released — and this start goes on
/// alone on its own root: a start refused here would leave the host with
/// no new set, a worse gap than the one the handover closes.
pub fn take<P>(
    dir: &Path,
    root: &Path,
    manifest_path: &Path,
    key: Result<Option<VerifyingKey>, String>,
    proof: &RootProof<'_>,
    adopt: impl FnOnce(&Path, &[PinEntry]) -> Result<P, String>,
) -> Taken<P> {
    let read = || match key {
        Ok(Some(vk)) => read_verified(manifest_path, &vk),
        Ok(None) => Err("no agent key to verify it".to_string()),
        Err(e) => Err(format!("the agent key: {e}")),
    };
    take_with(dir, root, read, proof, adopt)
}

/// [`take`] with the manifest read by `read`.
pub fn take_with<P>(
    dir: &Path,
    root: &Path,
    read: impl FnOnce() -> Result<Manifest, String>,
    proof: &RootProof<'_>,
    adopt: impl FnOnce(&Path, &[PinEntry]) -> Result<P, String>,
) -> Taken<P> {
    // fix round of #662 (F3): the root's name taken by a directory the
    // predecessor did not make — set aside (its entries foreign, signed),
    // the name made again: never reused. Fix round 2 (N3): whatever kept
    // the handover from being taken, the root is one this start proves its
    // own — the handover set's protected directory, or made again,
    // protected and empty — or it is said unproven (never refused)
    let unproven = |g: u64, why: String| {
        let mut l = Leftover::at(dir, g, why);
        (l.root_set_aside, l.root_unproven) = prove_root(root, proof);
        Taken::Leftover(l)
    };
    let manifest = match read() {
        Ok(m) => m,
        Err(why) => return unproven(0, format!("its manifest: {why}")),
    };
    let g = manifest.generation;
    if let Err(why) = this_boot(&manifest) {
        return unproven(g, why);
    }
    // fix round 3 of #662 (HGB, the coordinator's decision: a leftover set
    // of ours kept attached beside this start's refused its watchdog — the
    // rollback INCOMPLETE, the host without a supervisor): the manifest
    // verified and of this boot, the predecessor's next root lost (the
    // give-back of a rollback lost to a root re-making the name) — a root
    // this start proves its own is as fresh as the predecessor's: the
    // predecessor adopted per the manifest and released on the proof, as
    // in a normal handover. An unproven root never releases it.
    let root_taken = match the_next_root(root, &manifest) {
        Ok(()) => None,
        Err(why) => match prove_root(root, proof) {
            (done, None) => Some(format!(
                "{why}; {}",
                done.unwrap_or_else(|| "the root an earlier start of this handover made and \
                     proved its own, kept"
                    .to_string())
            )),
            (done, Some(unproven_why)) => {
                let mut l = Leftover::at(dir, g, why);
                (l.root_set_aside, l.root_unproven) = (done, Some(unproven_why));
                return Taken::Leftover(l);
            }
        },
    };
    let leftover = |g: u64, why: String| Taken::Leftover(Leftover::at(dir, g, why));
    match adopt(dir, &manifest.pins) {
        Ok(predecessor) => Taken::Adopted {
            manifest,
            predecessor,
            root_taken,
        },
        Err(why) => leftover(g, format!("adopting {}: {why}", dir.display())),
    }
}

// ── The window outlasts the new agent's load (lot 2.4b) ────────────────

/// How often the successor renews the predecessor's window heartbeat (the
/// kernel ends a window [`common::wire::WINDOW_AGENT_GRACE_NS`] after the
/// last one).
pub const WINDOW_RENEW_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// Lot 2.4b: the predecessor's window slot `slot` with its heartbeat
/// renewed at `now_boot_ns` by its successor — only the window of the
/// verified manifest (`generation`), only while the grant is before its
/// deadline; the deadline and the first grant never move (the window's
/// renewals' cap, 600 s from its first grant, stays its bound), the
/// heartbeat never goes back. `Err` why not (the renewals stop).
pub fn renewed_heartbeat(
    slot: common::wire::FsGrantV2,
    generation: u64,
    now_boot_ns: u64,
) -> Result<common::wire::FsGrantV2, String> {
    if slot.nonce == 0 || slot.generation == 0 {
        return Err("the predecessor's window slot holds no window".into());
    }
    if slot.generation != generation {
        return Err(format!(
            "the predecessor's window slot holds window {}, not the manifest's {generation}",
            slot.generation
        ));
    }
    if now_boot_ns >= slot.expires_boot_ns {
        return Err(format!(
            "window {generation} reached its deadline (its 600 s cap from the first grant)"
        ));
    }
    Ok(common::wire::FsGrantV2 {
        heartbeat_boot_ns: now_boot_ns.max(slot.heartbeat_boot_ns),
        ..slot
    })
}

/// The predecessor's window slot (`FS_GRANT_V2[0]` pinned in `dir`).
type GrantBytes = [u8; std::mem::size_of::<common::wire::FsGrantV2>()];

fn grant_slot(dir: &Path) -> Result<aya::maps::Array<aya::maps::MapData, GrantBytes>, String> {
    let name = common::wire::FS_GRANT_V2_MAP_NAME;
    let data = aya::maps::MapData::from_pin(dir.join(name))
        .map_err(|e| format!("opening the predecessor's {name}: {e}"))?;
    aya::maps::Array::try_from(aya::maps::Map::Array(data)).map_err(|e| e.to_string())
}

/// Lot 2.4b: renew the heartbeat of the window `generation` in the
/// predecessor's set pinned at `dir` ([`renewed_heartbeat`]); the slot as
/// written.
pub fn renew_predecessor_window(
    dir: &Path,
    generation: u64,
    now_boot_ns: u64,
) -> Result<common::wire::FsGrantV2, String> {
    let mut a = grant_slot(dir)?;
    let bytes = a.get(&0, 0).map_err(|e| e.to_string())?;
    let slot: common::wire::FsGrantV2 = bytemuck::pod_read_unaligned(&bytes);
    let renewed = renewed_heartbeat(slot, generation, now_boot_ns)?;
    let mut out: GrantBytes = [0; std::mem::size_of::<common::wire::FsGrantV2>()];
    out.copy_from_slice(bytemuck::bytes_of(&renewed));
    a.set(0, &out, 0).map_err(|e| e.to_string())?;
    Ok(renewed)
}

/// What the successor's renewals of the predecessor's window did — in the
/// handover's signed record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Renewals {
    /// Heartbeats written.
    pub count: u64,
    /// The first and the last (`CLOCK_BOOTTIME` ns; 0: none).
    pub first_boot_ns: u64,
    pub last_boot_ns: u64,
    /// The window's deadline, as the slot holds it (never moved).
    pub expires_boot_ns: u64,
    /// Why they stopped before the handover ended (`None`: they did not).
    pub stopped: Option<String>,
}

impl Renewals {
    /// One renewal's outcome at `now_boot_ns`; `false` once they stop.
    pub fn note(&mut self, now_boot_ns: u64, r: Result<common::wire::FsGrantV2, String>) -> bool {
        match r {
            Ok(g) => {
                self.count += 1;
                if self.first_boot_ns == 0 {
                    self.first_boot_ns = now_boot_ns;
                }
                self.last_boot_ns = now_boot_ns;
                self.expires_boot_ns = g.expires_boot_ns;
                true
            }
            Err(why) => {
                self.stopped = Some(why);
                false
            }
        }
    }

    /// Its fields in the signed record.
    pub fn fields(&self) -> serde_json::Value {
        serde_json::json!({
            "count": self.count,
            "first_boot_ns": self.first_boot_ns,
            "last_boot_ns": self.last_boot_ns,
            "expires_boot_ns": self.expires_boot_ns,
            "stopped": self.stopped,
        })
    }
}

/// The successor's renewals of the predecessor's window, running from the
/// adoption until [`WindowRenewal::finish`] (the proof made or refused).
pub struct WindowRenewal {
    stop: Arc<std::sync::atomic::AtomicBool>,
    seen: Arc<std::sync::Mutex<Renewals>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WindowRenewal {
    /// Start renewing the window `generation` of the set at `dir`: one
    /// heartbeat now, then every [`WINDOW_RENEW_EVERY`], until finished
    /// or refused ([`renewed_heartbeat`]).
    pub fn start(dir: PathBuf, generation: u64) -> WindowRenewal {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::new(std::sync::Mutex::new(Renewals::default()));
        let (s, n) = (stop.clone(), seen.clone());
        let thread = std::thread::Builder::new()
            .name("nn-handover-win".into())
            .spawn(move || {
                use std::sync::atomic::Ordering;
                // the core's set, whoever starts it (a map of the
                // predecessor's set written: the core's work, no role's)
                crate::caps::restore_core();
                while !s.load(Ordering::SeqCst) {
                    let now = super::trusted_installer::boottime_ns();
                    let r = renew_predecessor_window(&dir, generation, now);
                    if let Err(why) = &r {
                        tracing::warn!(error = %why, "anti-tamper handover: the predecessor's window no longer renewed");
                    }
                    if !n.lock().unwrap_or_else(|p| p.into_inner()).note(now, r) {
                        return;
                    }
                    let until = std::time::Instant::now() + WINDOW_RENEW_EVERY;
                    while !s.load(Ordering::SeqCst) && std::time::Instant::now() < until {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
            })
            .map_err(|e| {
                seen.lock().unwrap_or_else(|p| p.into_inner()).stopped =
                    Some(format!("the renewal thread did not start: {e}"));
            })
            .ok();
        WindowRenewal { stop, seen, thread }
    }

    /// Stop renewing (before the predecessor's pins go, or with its set
    /// kept): what the renewals did.
    pub fn finish(mut self) -> Renewals {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.seen.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

/// The span of a handover (`CLOCK_BOOTTIME` ns): the old agent's stop,
/// this start's attach, the release (0 when not released).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub stopped_boot_ns: u64,
    pub attached_boot_ns: u64,
    pub released_boot_ns: u64,
}

/// The signed record's fields of a handover's outcome (op
/// [`HANDOVER_OP`]): released (with what) or kept (with why).
pub fn outcome_fields(
    m: &Manifest,
    span: Span,
    outcome: Result<&antitamper_bpf::held::Released, &str>,
    drained: &DrainCount,
    foreign: &[String],
    missing: &[String],
) -> serde_json::Value {
    let ms = |a: u64, b: u64| b.saturating_sub(a) / 1_000_000;
    let mut v = serde_json::json!({
        "generation": m.generation,
        "predecessor_pid": m.agent_pid,
        "span_boot_ns": {
            "old_stop": span.stopped_boot_ns,
            "new_attach": span.attached_boot_ns,
            "release": span.released_boot_ns,
        },
        "both_sets_attached_ms": if span.released_boot_ns > 0 {
            ms(span.attached_boot_ns, span.released_boot_ns)
        } else {
            0
        },
        "stop_to_attach_ms": ms(span.stopped_boot_ns, span.attached_boot_ns),
        "predecessor_records_drained": drained.total,
        "predecessor_records_signed": drained.signed,
        "predecessor_records_undecoded": drained.undecoded,
        "foreign_pins": foreign,
        "manifest_pins_missing": missing,
    });
    match outcome {
        Ok(r) => {
            v["outcome"] = "released".into();
            v["verified_programs"] = r.verified_programs.into();
            v["released"] = serde_json::json!({
                "links": r.links, "programs": r.programs, "others": r.others,
            });
            v["left"] = serde_json::json!(r.left);
        }
        Err(why) => {
            v["outcome"] = "kept".into();
            v["why"] = why.into();
        }
    }
    v
}

/// The op of the handover's signed records.
pub const HANDOVER_OP: &str = "upgrade_handover";

/// The op of a predecessor record drained during a handover.
pub const PREDECESSOR_RECORD_OP: &str = "upgrade_handover_predecessor_record";

/// Sign one record (`op`, `extra`) into `log`, said in the journal when it
/// cannot be.
pub fn sign(
    log: &parking_lot::Mutex<crate::audit::AuditLog>,
    op: &str,
    result: &str,
    extra: serde_json::Value,
) {
    let draft = crate::audit::AuditEntryDraft {
        op: op.to_string(),
        extra,
        key_fp: "agent-self".to_string(),
        cosigner_fps: Vec::new(),
        result: result.to_string(),
        client_pid: std::process::id(),
        client_uid: 0,
        client_comm: "northnarrow-agent".to_string(),
        client_exe: None,
    };
    if let Err(e) = log.lock().append(draft) {
        tracing::error!(
            op,
            error = format!("{e:#}"),
            "anti-tamper handover: a record not signed"
        );
    }
}

/// What the drain of the predecessor's rings read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DrainCount {
    /// Records read.
    pub total: u64,
    /// Of them, signed one by one ([`DRAIN_SIGNED_MAX`] per ring).
    pub signed: u64,
    /// Of them, of a size this build does not decode (signed as bytes).
    pub undecoded: u64,
    /// Signed one by one, per ring ([`ring_slot`]).
    pub signed_by_ring: [u64; RING_SLOTS],
}

/// The rings' budget slots: one per handed-over ring, one for any other.
pub const RING_SLOTS: usize = HANDOVER_RINGS.len() + 1;

/// The budget slot of the ring `ring` (the last: a ring not handed over).
pub fn ring_slot(ring: &str) -> usize {
    HANDOVER_RINGS
        .iter()
        .position(|r| *r == ring)
        .unwrap_or(HANDOVER_RINGS.len())
}

/// Fix round of #662 (the drain's cap): the most distinct (actor, object,
/// hook) keys of each ring the signed summary of the records past
/// [`DRAIN_SIGNED_MAX`] keeps — a flood of one trivial refusal is one key, so the refusal that
/// matters keeps its own.
pub const DRAIN_SUMMARY_KEYS: usize = 64;

/// The most distinct hooks of each ring the summary counts once that
/// ring's keys are full: every hook that refused stays named.
pub const DRAIN_SUMMARY_HOOKS: usize = 64;

/// The op of the summary's signed record.
pub const PREDECESSOR_SUMMARY_OP: &str = "upgrade_handover_predecessor_summary";

/// Who did what to what, in one predecessor record: the summary's key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecordKey {
    /// The ring.
    pub ring: String,
    /// The hook or operation (`undecoded` for another size).
    pub hook: String,
    /// The actor (pid and comm).
    pub actor: String,
    /// The object (inode, BPF argument, window detail).
    pub object: String,
}

/// The [`RecordKey`] of one record of the ring `ring`.
pub fn record_key(ring: &str, bytes: &[u8]) -> RecordKey {
    use common::wire::{BpfSyscallRaw, FsProtectDenialRaw, WindowEventRaw};
    let comm = |c: &[u8]| {
        let end = c.iter().position(|b| *b == 0).unwrap_or(c.len());
        String::from_utf8_lossy(&c[..end])
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect::<String>()
    };
    let key = |hook: String, actor: String, object: String| RecordKey {
        ring: ring.to_string(),
        hook,
        actor,
        object,
    };
    let decoded = match ring {
        "FS_PROTECT_EVENTS" => bytemuck::try_from_bytes::<FsProtectDenialRaw>(bytes)
            .ok()
            .map(|r| {
                key(
                    format!("operation {}", r.operation),
                    format!("{} {}", r.attacker_pid, comm(&r.attacker_comm)),
                    format!("{}:{}", r.target_dev, r.target_ino),
                )
            }),
        "BPF_SYSCALL_EVENTS" => bytemuck::try_from_bytes::<BpfSyscallRaw>(bytes)
            .ok()
            .map(|r| {
                key(
                    format!("cmd {}", r.cmd),
                    format!("{} {}", r.pid, comm(&r.comm)),
                    format!("arg {}", r.arg),
                )
            }),
        "WINDOW_EVENTS" => bytemuck::try_from_bytes::<WindowEventRaw>(bytes)
            .ok()
            .map(|r| {
                key(
                    format!(
                        "kind {} class {} operation {}",
                        r.kind, r.class, r.operation
                    ),
                    format!("{}", r.tgid),
                    format!("detail {}", r.detail),
                )
            }),
        _ => None,
    };
    decoded.unwrap_or_else(|| {
        key(
            "undecoded".to_string(),
            "?".to_string(),
            format!("{} bytes", bytes.len()),
        )
    })
}

/// Fix round of #662: the records counted past [`DRAIN_SIGNED_MAX`],
/// coalesced — per (actor, object, hook) up to [`DRAIN_SUMMARY_KEYS`] of
/// each ring, then per hook up to [`DRAIN_SUMMARY_HOOKS`] of each ring,
/// then one count: a bounded cost (a flood in one ring takes no other
/// ring's keys), one signed record at the end ([`Self::fields`]).
#[derive(Debug, Default, Clone)]
pub struct DrainSummary {
    keys: std::collections::BTreeMap<RecordKey, (u64, u64, u64)>,
    hooks: std::collections::BTreeMap<(String, String), u64>,
    keys_by_ring: [usize; RING_SLOTS],
    hooks_by_ring: [usize; RING_SLOTS],
    other: u64,
}

impl DrainSummary {
    /// Count one record (its rank in the drain).
    pub fn note(&mut self, key: RecordKey, rank: u64) {
        if let Some((n, _, last)) = self.keys.get_mut(&key) {
            *n += 1;
            *last = rank;
            return;
        }
        let slot = ring_slot(&key.ring);
        if self.keys_by_ring[slot] < DRAIN_SUMMARY_KEYS {
            self.keys_by_ring[slot] += 1;
            self.keys.insert(key, (1, rank, rank));
            return;
        }
        let hook = (key.ring, key.hook);
        if let Some(n) = self.hooks.get_mut(&hook) {
            *n += 1;
        } else if self.hooks_by_ring[slot] < DRAIN_SUMMARY_HOOKS {
            self.hooks_by_ring[slot] += 1;
            self.hooks.insert(hook, 1);
        } else {
            self.other += 1;
        }
    }

    /// Nothing counted.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.hooks.is_empty() && self.other == 0
    }

    /// The summary's signed fields — `None` when nothing was counted.
    pub fn fields(&self, generation: u64) -> Option<serde_json::Value> {
        if self.is_empty() {
            return None;
        }
        let keys: Vec<serde_json::Value> = self
            .keys
            .iter()
            .map(|(k, (n, first, last))| {
                serde_json::json!({
                    "ring": k.ring, "hook": k.hook, "actor": k.actor, "object": k.object,
                    "count": n, "first_rank": first, "last_rank": last,
                })
            })
            .collect();
        let hooks: Vec<serde_json::Value> = self
            .hooks
            .iter()
            .map(|((ring, hook), n)| serde_json::json!({"ring": ring, "hook": hook, "count": n}))
            .collect();
        let counted = self.keys.values().map(|v| v.0).sum::<u64>()
            + self.hooks.values().sum::<u64>()
            + self.other;
        Some(serde_json::json!({
            "source": "predecessor",
            "generation": generation,
            "counted": counted,
            "keys": keys,
            "past_the_keys_by_hook": hooks,
            "past_the_hooks": self.other,
        }))
    }
}

/// One predecessor record of the ring `ring`, decoded as this build reads
/// that ring's records (`None`: another size), for its signed record —
/// marked as the predecessor's. The self-test's expected denial is NEVER
/// consulted here: a refusal by the predecessor's hooks is no proof of
/// this start's (`agent/src/boot/deny_selftest.rs`, `handover_proof`).
pub fn describe_record(ring: &str, bytes: &[u8]) -> Option<String> {
    let mut s = format!("{:?}", decode_record(ring, bytes)?);
    s.truncate(1024);
    Some(s)
}

/// One predecessor record of the ring `ring` as this build reads it
/// (`None`: another size, or not a handed-over ring).
fn decode_record(ring: &str, bytes: &[u8]) -> Option<nn_model::Event> {
    use common::wire::{BpfSyscallRaw, FsProtectDenialRaw, WindowEventRaw};
    use nn_model::Event;
    fn one<T: bytemuck::Pod>(bytes: &[u8]) -> Option<Event>
    where
        for<'a> Event: From<&'a T>,
    {
        bytemuck::try_from_bytes::<T>(bytes).ok().map(Event::from)
    }
    match ring {
        "FS_PROTECT_EVENTS" => one::<FsProtectDenialRaw>(bytes),
        "BPF_SYSCALL_EVENTS" => one::<BpfSyscallRaw>(bytes),
        "WINDOW_EVENTS" => one::<WindowEventRaw>(bytes),
        _ => None,
    }
}

/// Lot 2.8i (the fifth re-check of #685, P3-d): what an operator reads
/// beside two kinds of the predecessor's refusals every handover meets —
/// its hooks still enforce while the new set starts:
/// - a read of a process's state refused (`ptrace_read`): journald reads
///   the metadata of each process that logs, the agent's included, and
///   the predecessor's hooks refuse it for the agent's processes;
/// - a directory's removal refused (`rmdir`): the predecessor's hooks
///   still hold the identities (device, inode) of the files the installer
///   has just replaced, and a directory that took one of those numbers
///   (systemd's or a timer's temporary) is refused its removal.
///
/// `None` for any other record: no record is softened or dropped, the
/// note is beside it.
pub fn predecessor_note(e: &nn_model::Event) -> Option<&'static str> {
    use nn_model::{Event, FsProtectOperation as Op};
    let op = match e {
        Event::FsProtectDenial { operation, .. } => *operation,
        Event::WindowRecord {
            operation: Some(operation),
            ..
        } => *operation,
        _ => return None,
    };
    match op {
        Op::PtraceRead => Some(
            "a read of a process's state refused by the predecessor's hooks during the handover: \
             journald's read of the metadata of the agent's processes (the fields of their log \
             lines) meets it at every upgrade, harmless; any other reader is not that",
        ),
        Op::Rmdir => Some(
            "a directory's removal refused by the predecessor's hooks during the handover: they \
             still hold the identities (device, inode) of the files the installer has just \
             replaced, and a directory that took one of those numbers (systemd's or a timer's \
             temporary) is refused, left in place, harmless; a directory of the agent's is not that",
        ),
        _ => None,
    }
}

/// The signed fields of one drained record (`n`: its rank in the drain);
/// lot 2.8i: with a `note` for a kind every handover meets
/// ([`predecessor_note`]).
pub fn record_fields(generation: u64, ring: &str, n: u64, bytes: &[u8]) -> serde_json::Value {
    let event = decode_record(ring, bytes);
    let (decoded, detail) = match describe_record(ring, bytes) {
        Some(d) => (true, d),
        None => (false, hex::encode(&bytes[..bytes.len().min(256)])),
    };
    let mut v = serde_json::json!({
        "source": "predecessor",
        "generation": generation,
        "ring": ring,
        "rank": n,
        "decoded": decoded,
        "record": detail,
    });
    if let Some(note) = event.as_ref().and_then(predecessor_note) {
        v["note"] = serde_json::Value::from(note);
    }
    v
}

/// The predecessor's rings, opened read from their adopted pins.
pub struct Drain {
    generation: u64,
    rings: Vec<(String, aya::maps::RingBuf<aya::maps::MapData>)>,
    /// Rings named by the manifest that could not be opened (why).
    pub unopened: Vec<String>,
    pub count: DrainCount,
    /// The records past [`DRAIN_SIGNED_MAX`], coalesced.
    pub summary: DrainSummary,
}

impl Drain {
    /// Open each adopted `ring_*` pin of `adopted` (absolute paths).
    pub fn open(generation: u64, adopted: &[PathBuf]) -> Drain {
        let mut rings = Vec::new();
        let mut unopened = Vec::new();
        for p in adopted {
            let Some(name) = p
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix(RING_PIN_PREFIX))
            else {
                continue;
            };
            let opened = aya::maps::MapData::from_pin(p)
                .map_err(|e| e.to_string())
                .and_then(|md| {
                    aya::maps::RingBuf::try_from(aya::maps::Map::RingBuf(md))
                        .map_err(|e| e.to_string())
                });
            match opened {
                Ok(rb) => rings.push((name.to_string(), rb)),
                Err(e) => unopened.push(format!("{name}: {e}")),
            }
        }
        Drain {
            generation,
            rings,
            unopened,
            count: DrainCount::default(),
            summary: DrainSummary::default(),
        }
    }

    /// How many rings are open.
    pub fn rings(&self) -> usize {
        self.rings.len()
    }

    /// Read every record the rings hold now, each one signed (the first
    /// [`DRAIN_SIGNED_MAX`]) or counted into the summary.
    pub fn drain(&mut self, sign_one: &mut dyn FnMut(serde_json::Value)) {
        for (name, rb) in &mut self.rings {
            while let Some(item) = rb.next() {
                let bytes: &[u8] = &item;
                note_record(
                    self.generation,
                    &mut self.count,
                    &mut self.summary,
                    name,
                    bytes,
                    sign_one,
                );
            }
        }
    }

    /// The summary's signed fields ([`DrainSummary::fields`]).
    pub fn summary_fields(&self) -> Option<serde_json::Value> {
        self.summary.fields(self.generation)
    }
}

/// One drained record of `ring`: counted, signed while its ring is under
/// [`DRAIN_SIGNED_MAX`], coalesced into `summary` past it.
pub fn note_record(
    generation: u64,
    count: &mut DrainCount,
    summary: &mut DrainSummary,
    ring: &str,
    bytes: &[u8],
    sign_one: &mut dyn FnMut(serde_json::Value),
) {
    count.total += 1;
    if describe_record(ring, bytes).is_none() {
        count.undecoded += 1;
    }
    let slot = ring_slot(ring);
    if count.signed_by_ring[slot] < DRAIN_SIGNED_MAX {
        count.signed_by_ring[slot] += 1;
        count.signed += 1;
        sign_one(record_fields(generation, ring, count.total, bytes));
    } else {
        summary.note(record_key(ring, bytes), count.total);
    }
}

// ── The proof read at this start's own ring (lot 2.4b, lab round r10) ──

/// The most recent signal refusals [`ProofTap`] keeps while it is open.
pub const TAP_RECENT: usize = 256;

/// A signal refusal as the denials' ring pump decoded it: the refused
/// process, the signal, the target's tgid, the kernel time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Refusal {
    child: u32,
    signal: u64,
    target: u64,
    at_ns: u64,
}

#[derive(Debug, Default)]
struct TapInner {
    recent: std::collections::VecDeque<Refusal>,
    /// The handover self-tests' attempts: the refusal each must leave,
    /// and the window of kernel time it falls in.
    armed: Vec<(Refusal, u64)>,
}

/// Lot 2.4b (lab round r10, AlmaLinux 9 under a flood of the BPF guard's
/// events): the handover self-test's refusal read where this start's own
/// denials' ring is pumped, before the event bus. The tamper queue gives a
/// denial record 50 ms of room and drops it after (its flood's senders
/// wait for room ahead of it): under a sustained `bpf()` flood every
/// probe's refusal was dropped there and the upgrade rolled back. The
/// pump reads only this start's ring (`FS_PROTECT_EVENTS`, fresh at every
/// start, written by this start's programs alone); the predecessor's rings
/// are drained apart ([`Drain`]) and never reach it. Open only while a
/// handover is pending: closed, a record costs one atomic load.
#[derive(Debug)]
pub struct ProofTap {
    open: std::sync::atomic::AtomicBool,
    seen: std::sync::atomic::AtomicBool,
    inner: std::sync::Mutex<TapInner>,
}

impl ProofTap {
    pub const fn new() -> ProofTap {
        ProofTap {
            open: std::sync::atomic::AtomicBool::new(false),
            seen: std::sync::atomic::AtomicBool::new(false),
            inner: std::sync::Mutex::new(TapInner {
                recent: std::collections::VecDeque::new(),
                armed: Vec::new(),
            }),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, TapInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Start keeping this start's signal refusals (a handover pending,
    /// before its self-test).
    pub fn open(&self) {
        self.open.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Stop keeping them, and forget them (the handover decided).
    pub fn close(&self) {
        self.open.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut i = self.inner();
        i.recent.clear();
        i.armed.clear();
    }

    /// The pump's look at one decoded record of this start's denials'
    /// ring: a signal refusal kept (the last [`TAP_RECENT`]), the proof
    /// seen when it is an armed attempt's.
    pub fn observe(&self, event: &nn_model::Event) {
        if !self.open.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let nn_model::Event::FsProtectDenial {
            pid,
            operation: nn_model::FsProtectOperation::Signal,
            target_dev,
            target_ino,
            timestamp_ns,
            ..
        } = event
        else {
            return;
        };
        let r = Refusal {
            child: *pid,
            signal: *target_dev,
            target: *target_ino,
            at_ns: *timestamp_ns,
        };
        let mut i = self.inner();
        if i.armed.iter().any(|(a, until)| meets(a, *until, &r)) {
            self.seen.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if i.recent.len() >= TAP_RECENT {
            i.recent.pop_front();
        }
        i.recent.push_back(r);
    }

    /// A handover self-test's attempt: `child` sent `signal` to `target`
    /// between `from_ns` and `until_ns` (`CLOCK_MONOTONIC`, the kernel's
    /// record time) — its refusal, already pumped or still to come, is the
    /// proof.
    pub fn arm(&self, child: u32, signal: u64, target: u64, from_ns: u64, until_ns: u64) {
        let a = Refusal {
            child,
            signal,
            target,
            at_ns: from_ns,
        };
        let mut i = self.inner();
        if i.recent.iter().any(|r| meets(&a, until_ns, r)) {
            self.seen.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        i.armed.push((a, until_ns));
    }

    /// Whether an armed attempt's refusal was pumped from this start's
    /// own ring.
    pub fn seen(&self) -> bool {
        self.seen.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Default for ProofTap {
    fn default() -> Self {
        ProofTap::new()
    }
}

/// `r` is the refusal the attempt `a` (from `a.at_ns` to `until_ns`) leaves.
fn meets(a: &Refusal, until_ns: u64, r: &Refusal) -> bool {
    r.child == a.child
        && r.signal == a.signal
        && r.target == a.target
        && (a.at_ns..=until_ns).contains(&r.at_ns)
}

/// The process's tap: the `fs_protect` pump observes, the handover
/// self-test arms, the release thread reads.
pub static PROOF_TAP: ProofTap = ProofTap::new();

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(pid: u32, sig: u64, target: u64, ts: u64) -> nn_model::Event {
        nn_model::Event::FsProtectDenial {
            pid,
            uid: 0,
            comm: "northnarrow-age".to_string(),
            target_dev: sig,
            target_ino: target,
            operation: nn_model::FsProtectOperation::Signal,
            timestamp_ns: ts,
        }
    }

    /// Named test (lot 2.4b, lab round r10): the proof read at this
    /// start's own denials' ring pump — the armed attempt's refusal, pumped
    /// before or after the arm; never while closed, never another child's,
    /// signal's, target's, operation's or time's; the history bounded.
    #[test]
    fn the_proof_tap_sees_only_the_armed_attempt_s_refusal() {
        // closed: nothing kept
        let t = ProofTap::new();
        t.observe(&refusal(10, 10, 20, 1_500));
        t.arm(10, 10, 20, 1_000, 2_000);
        assert!(!t.seen(), "a closed tap keeps nothing");
        // pumped before the arm (the child is reaped after its refusal)
        let t = ProofTap::new();
        t.open();
        t.observe(&refusal(10, 10, 20, 1_500));
        assert!(!t.seen());
        t.arm(10, 10, 20, 1_000, 2_000);
        assert!(t.seen(), "the refusal pumped before the arm");
        // pumped after the arm
        let t = ProofTap::new();
        t.open();
        t.arm(11, 10, 21, 1_000, 2_000);
        t.observe(&refusal(11, 10, 21, 2_000));
        assert!(t.seen(), "the refusal pumped after the arm");
        // anything else is none
        let t = ProofTap::new();
        t.open();
        t.arm(12, 10, 22, 1_000, 2_000);
        for e in [
            refusal(99, 10, 22, 1_500),
            refusal(12, 9, 22, 1_500),
            refusal(12, 10, 99, 1_500),
            refusal(12, 10, 22, 999),
            refusal(12, 10, 22, 2_001),
        ] {
            t.observe(&e);
        }
        let mut move_denial = refusal(12, 10, 22, 1_500);
        if let nn_model::Event::FsProtectDenial { operation, .. } = &mut move_denial {
            *operation = nn_model::FsProtectOperation::CgroupMove;
        }
        t.observe(&move_denial);
        assert!(
            !t.seen(),
            "another child, signal, target, time or operation"
        );
        // the history is bounded: an old refusal goes
        let t = ProofTap::new();
        t.open();
        t.observe(&refusal(13, 10, 23, 1_500));
        for n in 0..TAP_RECENT {
            t.observe(&refusal(1_000 + n as u32, 10, 1, 1_500));
        }
        t.arm(13, 10, 23, 1_000, 2_000);
        assert!(!t.seen(), "kept at most TAP_RECENT");
        // closed again: forgotten
        let t = ProofTap::new();
        t.open();
        t.observe(&refusal(14, 10, 24, 1_500));
        t.close();
        t.open();
        t.arm(14, 10, 24, 1_000, 2_000);
        assert!(!t.seen(), "closing forgets");
    }

    #[derive(Debug)]
    struct Key(ed25519_dalek::SigningKey);
    impl Signer for Key {
        fn sign(&self, msg: &[u8]) -> Signature {
            use ed25519_dalek::Signer as _;
            self.0.sign(msg)
        }
        fn verifying_key(&self) -> VerifyingKey {
            self.0.verifying_key()
        }
    }

    fn manifest() -> Manifest {
        let e = |rel: &str, kind, id| PinEntry {
            rel: PathBuf::from(rel),
            kind,
            id,
        };
        Manifest {
            generation: 42,
            stopped_boot_ns: 9_000_000_000,
            agent_pid: 811,
            boot_id: boot_id().unwrap(),
            next_root: (0, 0),
            pins: vec![
                e("prog_task_kill", ObjKind::Prog, 41),
                e("link_task_kill", ObjKind::Link, 7),
                e("sysctl/link_sysctl", ObjKind::Link, 8),
                e("PROTECTED_PIDS", ObjKind::Map, 12),
            ],
        }
    }

    /// Named test (lot 2.4b, the hardened handover's requirement 4): the
    /// manifest the old agent signs is the one the new agent reads — with
    /// the agent's key only: another key, a byte changed (a pin added, an
    /// id moved), a signature cut or a pin path that climbs out of the
    /// root are refused.
    #[test]
    fn a_signed_manifest_naming_a_pin_outside_its_directory_is_refused() {
        // signed by the agent key, yet naming a path the adoption would
        // leave the handover directory by (or an absolute one): refused
        // when read, whatever signed it
        let key = Key(ed25519_dalek::SigningKey::from_bytes(&[0x24; 32]));
        for rel in [
            "../northnarrow/link_x",
            "/sys/fs/bpf/x",
            "sub/../../x",
            "a b",
        ] {
            let body = format!(
                "northnarrow-handover 2\ngeneration 42\nstopped_boot_ns 1\nagent_pid 7\n\
                 boot_id b\nnext_root 1 2\npin link 7 link_task_kill\npin link 3 {rel}\n"
            );
            let text = format!(
                "{body}sig {}\n",
                hex::encode(key.sign(body.as_bytes()).to_bytes())
            );
            let e = Manifest::verify(&text, &key.verifying_key()).unwrap_err();
            assert!(e.contains("the manifest line"), "{rel}: {e}");
        }
    }

    #[test]
    fn the_handover_manifest_is_the_old_agent_s_signed_one() {
        let key = Key(ed25519_dalek::SigningKey::from_bytes(&[0x24; 32]));
        let other = Key(ed25519_dalek::SigningKey::from_bytes(&[0x25; 32]));
        let m = manifest();
        let text = m.signed_with(&key).unwrap();
        let got = Manifest::verify(&text, &key.verifying_key()).unwrap();
        let mut sorted = m.clone();
        sorted.pins.sort();
        assert_eq!(got, sorted);
        // fix round of #662: format 2 — the boot and the next pin root
        // signed with the rest
        assert!(
            text.starts_with("northnarrow-handover 2\ngeneration 42\n"),
            "{text}"
        );
        assert!(text.contains(&format!(
            "\nboot_id {}\nnext_root 0 0\n",
            boot_id().unwrap()
        )));
        let reboot = text.replacen("\nboot_id ", "\nboot_id x", 1);
        assert!(Manifest::verify(&reboot, &key.verifying_key()).is_err());
        let other_root = text.replacen("\nnext_root 0 0\n", "\nnext_root 0 1\n", 1);
        assert!(Manifest::verify(&other_root, &key.verifying_key()).is_err());

        let e = Manifest::verify(&text, &other.verifying_key()).unwrap_err();
        assert!(e.contains("not the agent key's"), "{e}");
        let planted = text.replacen(
            "pin link 7 link_task_kill\n",
            "pin link 7 link_task_kill\npin link 77 link_planted\n",
            1,
        );
        assert!(Manifest::verify(&planted, &key.verifying_key()).is_err());
        let moved = text.replacen("pin map 12 ", "pin map 13 ", 1);
        assert!(Manifest::verify(&moved, &key.verifying_key()).is_err());
        let cut = text.lines().take(5).collect::<Vec<_>>().join("\n");
        assert!(Manifest::verify(&cut, &key.verifying_key()).is_err());

        let mut climbs = m.clone();
        climbs.pins.push(PinEntry {
            rel: PathBuf::from("../northnarrow/link_x"),
            kind: ObjKind::Link,
            id: 3,
        });
        assert!(
            climbs
                .signed_with(&key)
                .unwrap_err()
                .contains("cannot be named")
        );
        let mut spaced = m.clone();
        spaced.pins[0].rel = PathBuf::from("link a");
        assert!(spaced.signed_with(&key).is_err());
        // a body signed by the key but naming no pin, or no window, is none
        let mut empty = m.clone();
        empty.pins.clear();
        let t = empty.signed_with(&key).unwrap();
        assert!(
            Manifest::verify(&t, &key.verifying_key())
                .unwrap_err()
                .contains("no pin")
        );
        let mut nowin = m;
        nowin.generation = 0;
        let t = nowin.signed_with(&key).unwrap();
        assert!(Manifest::verify(&t, &key.verifying_key()).is_err());
    }

    /// Named test (lot 2.4b, lab round 1): the rings an upgrade hands over
    /// are kept by a duplicate of the load's own descriptor — only those,
    /// the latest load's replacing an earlier one's — and pinned from it at
    /// the stop (never a handle taken again by id, which the stop was
    /// refused on 5.15 and 6.8).
    #[test]
    fn the_handed_over_rings_are_kept_by_the_load_s_own_descriptor() {
        let f = std::fs::File::open("/dev/null").unwrap();
        use std::os::fd::AsFd;
        remember_ring("NOT_A_HANDED_OVER_RING", f.as_fd()).unwrap();
        assert!(!rings_kept().contains(&"NOT_A_HANDED_OVER_RING".to_string()));
        remember_ring("WINDOW_EVENTS", f.as_fd()).unwrap();
        remember_ring("WINDOW_EVENTS", f.as_fd()).unwrap();
        let kept = rings_kept();
        assert_eq!(
            kept.iter().filter(|n| *n == "WINDOW_EVENTS").count(),
            1,
            "{kept:?}"
        );
        // a descriptor that is no map: the pin is refused, said by the ring's name
        let dir = std::env::temp_dir().join(format!("nn-handover-r-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = pin_rings(&dir).unwrap_err();
        assert!(e.contains("pinning the ring"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Named test (lot 2.4b): no manifest is written without the agent's
    /// key held by this start (none is installed in a unit test).
    #[test]
    fn no_manifest_without_the_agent_s_key() {
        let dir = std::env::temp_dir().join(format!("nn-handover-m-{}", std::process::id()));
        let e =
            write_for_stop(&dir, 1, &dir.join("m"), &crate::chainlog::NoProtection).unwrap_err();
        assert!(e.contains("key is not held"), "{e}");
        assert!(!dir.join("m").exists());
    }

    /// A state directory that takes no new entry outside the dance: mode
    /// 0500, opened to 0700 for the dance only (`chattr +i`'s shape for a
    /// process without CAP_DAC_OVERRIDE), as `combat::reconcile`'s tests.
    struct ClosedDir {
        dir: std::path::PathBuf,
        dances: std::sync::atomic::AtomicUsize,
    }

    impl ClosedDir {
        fn new(dir: &Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            Self {
                dir: dir.to_path_buf(),
                dances: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        fn dances(&self) -> usize {
            self.dances.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl crate::chainlog::ProtectionManager for ClosedDir {
        fn with_mutable_dir(
            &self,
            f: &mut dyn FnMut() -> anyhow::Result<()>,
        ) -> anyhow::Result<()> {
            use std::os::unix::fs::PermissionsExt;
            self.dances
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
            let r = f();
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o500))?;
            r
        }
        fn register_active(&self, _path: &Path) -> anyhow::Result<()> {
            Ok(())
        }
    }

    /// Named test (lot 2.4b, lab round 4, H1: an agent's first upgrade was
    /// refused at its stop, "writing /var/lib/northnarrow/handover.manifest:
    /// Operation not permitted" — the state directory is `chattr +i` from
    /// each start on; only a rolled-back upgrade's restore had lifted it):
    /// in a directory that takes no new entry, the manifest is written and
    /// removed inside the state directory's dance, once each, and replaced
    /// over an existing one (a released handover's) the same way.
    #[test]
    fn the_manifest_is_written_and_removed_inside_the_state_dir_s_dance() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root writes into a 0500 directory");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("handover.manifest");
        let closed = ClosedDir::new(dir.path());
        // a plain write is what the closed directory refuses
        let plain = antitamper_bpf::atomic_file::replace(&p, b"x", 0o600).unwrap_err();
        assert_eq!(plain.kind(), std::io::ErrorKind::PermissionDenied);
        write_manifest(&p, "one\n", &closed).expect("written inside the dance");
        assert_eq!(closed.dances(), 1);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one\n");
        write_manifest(&p, "two\n", &closed).expect("replaced inside the dance");
        assert_eq!(closed.dances(), 2);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "two\n");
        assert!(
            std::fs::remove_file(&p).is_err(),
            "a plain unlink is refused"
        );
        assert_eq!(remove_manifest(&p, &closed), Ok(true));
        assert_eq!(closed.dances(), 3);
        assert!(!p.exists());
        // none there: no dance, nothing to say
        assert_eq!(remove_manifest(&p, &closed), Ok(false));
        assert_eq!(closed.dances(), 3);
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// Named test (the fix round of #662, its lab on 6.8): a foreign
    /// `bpftool` listing every 300 ms during a handover made ~1300 records
    /// on the predecessor's BPF guard ring; with one budget for all rings
    /// they took the 256 signed records and the summary's 64 keys, and the
    /// deny hooks' refusals of that handover (a window member's writes to
    /// the successor) were only counted per hook. Each ring has its own
    /// budgets: those refusals are signed one by one.
    #[test]
    fn a_flood_in_one_ring_cannot_hide_another_ring_s_records() {
        use common::wire::{BpfSyscallRaw, FsProtectDenialRaw};
        let bpf = |arg: u32| {
            let mut r: BpfSyscallRaw = bytemuck::Zeroable::zeroed();
            r.pid = 22205;
            r.cmd = 0xffff_0001;
            r.arg = arg;
            r.comm[..7].copy_from_slice(b"bpftool");
            bytemuck::bytes_of(&r).to_vec()
        };
        let fs = |op: u8| {
            let mut r: FsProtectDenialRaw = bytemuck::Zeroable::zeroed();
            r.attacker_pid = 17516;
            r.target_dev = 8;
            r.target_ino = 77;
            r.operation = op;
            bytemuck::bytes_of(&r).to_vec()
        };
        let (mut count, mut summary) = (DrainCount::default(), DrainSummary::default());
        let signed = std::cell::RefCell::new(Vec::new());
        let mut sign_one = |v: serde_json::Value| signed.borrow_mut().push(v);
        for i in 0..5_000u32 {
            note_record(
                3,
                &mut count,
                &mut summary,
                "BPF_SYSCALL_EVENTS",
                &bpf(i),
                &mut sign_one,
            );
        }
        for op in [4u8, 6, 14] {
            note_record(
                3,
                &mut count,
                &mut summary,
                "FS_PROTECT_EVENTS",
                &fs(op),
                &mut sign_one,
            );
        }
        let signed = signed.into_inner();
        let fs_signed: Vec<_> = signed
            .iter()
            .filter(|v| v["ring"] == "FS_PROTECT_EVENTS")
            .collect();
        assert_eq!(fs_signed.len(), 3, "the refusals signed one by one");
        assert!(
            fs_signed
                .iter()
                .all(|v| v["record"].as_str().unwrap().contains("17516"))
        );
        assert_eq!(signed.len() as u64, DRAIN_SIGNED_MAX + 3);
        assert_eq!(
            count.signed_by_ring[ring_slot("BPF_SYSCALL_EVENTS")],
            DRAIN_SIGNED_MAX
        );
        let v = summary.fields(3).unwrap();
        assert_eq!(v["counted"], 5_000 - DRAIN_SIGNED_MAX);
        assert_eq!(v["keys"].as_array().unwrap().len(), DRAIN_SUMMARY_KEYS);
        // past its keys, the flood is one hook's count
        let hooks = v["past_the_keys_by_hook"].as_array().unwrap();
        assert_eq!(hooks.len(), 1, "{v}");
        assert_eq!(
            hooks[0]["count"],
            5_000 - DRAIN_SIGNED_MAX - DRAIN_SUMMARY_KEYS as u64
        );
        assert_eq!(ring_slot("EVENTS"), HANDOVER_RINGS.len());
    }

    /// Named test (the fix round of #662, the drain's cap): past
    /// DRAIN_SIGNED_MAX the predecessor's records are coalesced per (actor,
    /// object, hook) — a flood of one trivial refusal cannot hide the one
    /// that matters: it keeps its own key, signed in one summary; past the
    /// keys every hook stays named; the cost is bounded.
    #[test]
    fn a_flood_past_the_signed_records_cannot_hide_the_one_that_matters() {
        use common::wire::FsProtectDenialRaw;
        let rec = |pid: u32, ino: u64, op: u8| {
            let mut r: FsProtectDenialRaw = bytemuck::Zeroable::zeroed();
            r.attacker_pid = pid;
            r.target_ino = ino;
            r.target_dev = 8;
            r.operation = op;
            r.attacker_comm[..4].copy_from_slice(b"spam");
            bytemuck::bytes_of(&r).to_vec()
        };
        let (mut count, mut summary) = (DrainCount::default(), DrainSummary::default());
        let signed = std::cell::Cell::new(0u64);
        let mut sign_one = |_: serde_json::Value| signed.set(signed.get() + 1);
        for _ in 0..10_000 {
            note_record(
                7,
                &mut count,
                &mut summary,
                "FS_PROTECT_EVENTS",
                &rec(66, 1, 1),
                &mut sign_one,
            );
        }
        // the one that matters, past the signed ones
        note_record(
            7,
            &mut count,
            &mut summary,
            "FS_PROTECT_EVENTS",
            &rec(99, 4242, 3),
            &mut sign_one,
        );
        assert_eq!(signed.get(), DRAIN_SIGNED_MAX);
        assert_eq!((count.total, count.signed), (10_001, DRAIN_SIGNED_MAX));
        let v = summary.fields(7).unwrap();
        assert_eq!(v["counted"], 10_001 - DRAIN_SIGNED_MAX);
        let keys = v["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 2, "{v}");
        let it = keys
            .iter()
            .find(|k| k["object"] == "8:4242")
            .expect("its own key");
        assert_eq!(it["count"], 1);
        assert_eq!(it["actor"], "99 spam");
        assert_eq!(it["hook"], "operation 3");
        assert_eq!(it["first_rank"], 10_001);
        // past the keys: by hook, then one count — bounded
        let mut summary = DrainSummary::default();
        let mut count = DrainCount {
            signed_by_ring: [DRAIN_SIGNED_MAX; RING_SLOTS],
            ..Default::default()
        };
        for i in 0..(DRAIN_SUMMARY_KEYS as u64 + 10) {
            note_record(
                7,
                &mut count,
                &mut summary,
                "FS_PROTECT_EVENTS",
                &rec(1, 100 + i, 1),
                &mut sign_one,
            );
        }
        note_record(
            7,
            &mut count,
            &mut summary,
            "FS_PROTECT_EVENTS",
            &rec(1, 9, 5),
            &mut sign_one,
        );
        for op in 0..=255u8 {
            note_record(
                7,
                &mut count,
                &mut summary,
                "BPF_SYSCALL_EVENTS",
                &[op; 3],
                &mut sign_one,
            );
        }
        let v = summary.fields(7).unwrap();
        // the FS ring's keys full; the BPF ring's undecoded records its own key
        let keys = v["keys"].as_array().unwrap();
        let in_ring = |r: &str| keys.iter().filter(|k| k["ring"] == r).count();
        assert_eq!(in_ring("FS_PROTECT_EVENTS"), DRAIN_SUMMARY_KEYS);
        assert_eq!(in_ring("BPF_SYSCALL_EVENTS"), 1);
        let hooks = v["past_the_keys_by_hook"].as_array().unwrap();
        assert!(hooks.len() <= DRAIN_SUMMARY_HOOKS);
        assert!(
            hooks
                .iter()
                .any(|h| h["hook"] == "operation 5" && h["count"] == 1),
            "{v}"
        );
        assert_eq!(v["counted"], DRAIN_SUMMARY_KEYS as u64 + 11 + 256);
        assert!(DrainSummary::default().fields(7).is_none());
        // the hooks bounded too: past them, one count
        let mut summary = DrainSummary::default();
        for i in 0..DRAIN_SUMMARY_KEYS as u64 {
            note_record(
                7,
                &mut count,
                &mut summary,
                "FS_PROTECT_EVENTS",
                &rec(2, 500 + i, 0),
                &mut sign_one,
            );
        }
        for op in 1..=100u8 {
            note_record(
                7,
                &mut count,
                &mut summary,
                "FS_PROTECT_EVENTS",
                &rec(3, 9, op),
                &mut sign_one,
            );
        }
        let v = summary.fields(7).unwrap();
        assert_eq!(
            v["past_the_keys_by_hook"].as_array().unwrap().len(),
            DRAIN_SUMMARY_HOOKS
        );
        assert_eq!(v["past_the_hooks"], 100 - DRAIN_SUMMARY_HOOKS as u64);
        // another ring's hooks have their own budget: the window's ring past
        // its keys still names its hook
        let win = |detail: u64| {
            let mut r: common::wire::WindowEventRaw = bytemuck::Zeroable::zeroed();
            r.detail = detail;
            r.kind = 9;
            bytemuck::bytes_of(&r).to_vec()
        };
        for d in 0..=DRAIN_SUMMARY_KEYS as u64 {
            note_record(
                7,
                &mut count,
                &mut summary,
                "WINDOW_EVENTS",
                &win(d),
                &mut sign_one,
            );
        }
        let v = summary.fields(7).unwrap();
        let hooks = v["past_the_keys_by_hook"].as_array().unwrap();
        assert!(
            hooks
                .iter()
                .any(|h| h["ring"] == "WINDOW_EVENTS" && h["count"] == 1),
            "{v}"
        );
        assert_eq!(v["past_the_hooks"], 100 - DRAIN_SUMMARY_HOOKS as u64);
    }

    /// Named test (lot 2.4e: a High `pin_lock_missing` at every benign
    /// upgrade — the predecessor's set refused the successor's self-bind
    /// because its next root was protected there only as a directory, not
    /// as the place of a lock): every pin root registered in a set for a
    /// start that set still judges goes through [`protect_root_in`] — the
    /// old agent's next root and a start's root in its predecessor's set
    /// alike — which registers the lock's place beside the directory, and
    /// its withdrawal through [`release_root_in`], which withdraws both. A
    /// registration of a root by hand elsewhere in this file fails here.
    #[test]
    fn every_root_made_for_a_successor_is_the_place_of_its_lock_in_the_set_that_judges_it() {
        let src = include_str!("handover.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests {").unwrap()];
        let fn_body = |name: &str| {
            let at = code.find(name).unwrap();
            &code[at..at + code[at..].find("\n}\n").unwrap()]
        };
        let protect = fn_body("pub fn protect_root_in(");
        assert!(protect.contains("PROTECTED_DIR_FLAGS"), "{protect}");
        assert!(
            protect.contains("mount_guard::successor_root(set, key, true)"),
            "{protect}"
        );
        let release = fn_body("pub fn release_root_in(");
        assert!(release.contains("release_runtime_inodes(set, &[key])"));
        assert!(
            release.contains("mount_guard::successor_root(set, key, false)"),
            "{release}"
        );
        // the one registration of a directory in a set in this file
        assert_eq!(code.matches("register_runtime_inodes(").count(), 1);
        assert_eq!(code.matches("release_runtime_inodes(").count(), 1);
        for (f, set) in [
            ("pub fn make_next_root(", "root"),
            ("pub fn with_handover_set<", "dir"),
        ] {
            let body = fn_body(f);
            assert!(
                body.contains(&format!("protect_root_in({set}, key)"))
                    && body.contains(&format!("release_root_in({set}, key)")),
                "{f}: {body}"
            );
        }
    }

    /// Fix round of #662 (F3): the next root is made exclusively — an
    /// existing directory at its name (made by a racer between the removal
    /// of an empty leftover and the creation) fails the stop, never becomes
    /// the successor's root. Only a race tells it apart: read in the code.
    #[test]
    fn the_next_root_is_created_exclusively() {
        let src = include_str!("handover.rs");
        let fn_body = |name: &str| {
            let at = src.find(name).unwrap();
            &src[at..at + src[at..].find("\n}\n").unwrap()]
        };
        // fix round 2 of #662 (N2): the next root is made by the one maker
        // of a proven directory
        assert!(
            fn_body("pub fn make_next_root_with(")
                .contains("make_proven_dir(&next, protect, release)")
        );
        let body = fn_body("pub fn make_proven_dir(");
        assert!(body.contains(".create(path)"), "{body}");
        assert!(
            !body.contains("recursive("),
            "an existing directory taken: {body}"
        );
        assert!(!body.contains("create_dir_all"), "{body}");
    }

    /// Named test (lot 2.4b, B4; the fix round of #662, F4): the state the
    /// installer waits on is written signed by the agent's key for this
    /// boot — one state line, the reason on it — and verifies only with
    /// that key, for its window and boot.
    #[test]
    fn the_handover_state_is_signed_for_its_window_and_boot() {
        let dir = std::env::temp_dir().join(format!("nn-ho-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.state");
        let boot = "b00t-1";
        let key = Key(ed25519_dalek::SigningKey::from_bytes(&[0x24; 32]));
        let other = Key(ed25519_dalek::SigningKey::from_bytes(&[0x25; 32]));
        for st in [
            State::Attached(7),
            State::Releasing(7),
            State::Released(7),
            State::Kept(7, "the self-test: inconclusive\n(timeout)".into()),
            State::Alone(7, "its manifest: a bad signature".into()),
        ] {
            write_state_signed(&path, &st, &key, boot).unwrap();
            let raw = std::fs::read(&path).unwrap();
            let back =
                nn_proto::handover_state::judge(&raw, &key.verifying_key(), 7, boot).unwrap();
            assert_eq!(back.generation(), 7);
            if let State::Kept(_, why) = &back {
                assert!(why.contains("inconclusive") && !why.contains('\n'));
            } else {
                assert_eq!(back, st);
            }
            assert!(
                nn_proto::handover_state::judge(&raw, &other.verifying_key(), 7, boot).is_err()
            );
            assert!(nn_proto::handover_state::judge(&raw, &key.verifying_key(), 8, boot).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The `(dev, ino)` of the directory at `p`, as the manifest names it.
    /// A proof with nothing of the handover's set: no directory of it, a
    /// protection that always takes.
    fn free() -> RootProof<'static> {
        fn none(_: (u64, u64)) -> bool {
            false
        }
        fn took(_: (u64, u64)) -> Result<(), String> {
            Ok(())
        }
        fn gone(_: (u64, u64)) {}
        RootProof {
            ours: &none,
            protect: &took,
            release: &gone,
        }
    }

    fn dir_key(p: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(p).unwrap();
        (
            super::super::filesystem::stat_dev_to_kernel_dev(m.dev()),
            m.ino(),
        )
    }

    /// Named test (lot 2.4b fix round of #662, F3; requirement 4): the new
    /// agent pins only into the directory its predecessor made for it
    /// (`next_root` of the signed manifest, by device and inode) — with what
    /// an earlier start of the same handover pinned there (a crash's
    /// restart); a directory planted at that name while the pin root was
    /// moved aside (empty or holding maps) is never reused: set aside, its
    /// entries kept (foreign), the name made again empty and exclusively;
    /// another boot's manifest is no handover's. The head took a planted
    /// root for "this handover's own" on a state line any root could write.
    #[test]
    fn the_new_root_is_the_one_the_predecessor_made() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("northnarrow");
        let mut m = manifest();
        assert!(the_next_root(&root, &m).is_err(), "absent");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        m.next_root = dir_key(&root);
        assert!(the_next_root(&root, &m).is_ok());
        std::fs::write(root.join("sub/FS_GRANTS"), "").unwrap();
        assert!(the_next_root(&root, &m).is_ok(), "a crash's own pins");
        // planted at the name: another directory
        let planted = d.path().join("planted");
        std::fs::create_dir_all(&planted).unwrap();
        std::fs::write(planted.join("PROTECTED_PIDS"), "").unwrap();
        std::fs::rename(&root, d.path().join("moved")).unwrap();
        std::fs::rename(&planted, &root).unwrap();
        let e = the_next_root(&root, &m).unwrap_err();
        assert!(e.contains("never reused"), "{e}");
        let said = take_back_root(&root, &free()).unwrap();
        assert!(
            said.contains("set aside to") && said.contains("made again, protected"),
            "{said}"
        );
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            0,
            "made again empty"
        );
        let aside: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("northnarrow-taken-")
            })
            .collect();
        assert_eq!(aside.len(), 1);
        assert!(
            aside[0].path().join("PROTECTED_PIDS").exists(),
            "kept, not removed"
        );
        assert!(
            the_next_root(&root, &m).is_err(),
            "the new one is not the manifest's"
        );
        // another boot's manifest
        let mut other = manifest();
        other.boot_id = "00000000-0000-0000-0000-000000000000".into();
        assert!(this_boot(&other).unwrap_err().contains("another boot's"));
        assert!(this_boot(&manifest()).is_ok());
        // a start that cannot prove itself drops its own pins, the
        // directories stay (the unit's lock)
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/FS_GRANTS"), "").unwrap();
        std::fs::write(root.join("link_x"), "").unwrap();
        let (n, left) = drop_own_pins(&root);
        assert_eq!((n, left.len()), (2, 0));
        assert!(root.join("sub").is_dir());
        assert_eq!(drop_own_pins(&d.path().join("absent")), (0, vec![]));
    }

    /// Named test (lot 2.4b, fix round 2 of #662, N2): the next root is
    /// proven this stop's own ON ITS DESCRIPTOR once protected — a map
    /// another root pinned there in the microseconds between the `mkdir`
    /// and the protection (here: made by the protection itself) refuses
    /// the stop and the protection is released; so does a directory put at
    /// the name in that instant. The populated one is never reused: the
    /// next stop sets it aside (kept whole) and makes the name again. The
    /// head took whatever the directory held from its `mkdir` on.
    #[test]
    fn the_next_root_is_proven_empty_on_its_descriptor_once_protected() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("northnarrow");
        std::fs::create_dir_all(&root).unwrap();
        let next = d.path().join("northnarrow-next");
        let released = parking_lot::Mutex::new(Vec::new());
        let release = |k: (u64, u64)| released.lock().push(k);
        let plant = |_: (u64, u64)| {
            std::fs::write(next.join("PROTECTED_PIDS"), b"").unwrap();
            Ok(())
        };
        let e = make_next_root_with(&root, &plant, &release).unwrap_err();
        assert!(
            e.contains("made before its protection") && e.contains("PROTECTED_PIDS"),
            "{e}"
        );
        assert_eq!(
            *released.lock(),
            [dir_key(&next)],
            "its protection released"
        );
        // the name taken in the instant: no longer the directory it made
        let elsewhere = d.path().join("moved");
        let swap = |_: (u64, u64)| {
            std::fs::rename(&next, &elsewhere).unwrap();
            std::fs::create_dir(&next).unwrap();
            Ok(())
        };
        let _ = std::fs::remove_file(next.join("PROTECTED_PIDS"));
        let e = make_next_root_with(&root, &swap, &release).unwrap_err();
        assert!(e.contains("no longer names"), "{e}");
        // populated: set aside whole, the name made again, proven
        std::fs::write(next.join("PROTECTED_PIDS"), b"").unwrap();
        let took = |_: (u64, u64)| Ok(());
        let key = make_next_root_with(&root, &took, &release).unwrap();
        assert_eq!(key, dir_key(&next));
        assert_eq!(std::fs::read_dir(&next).unwrap().count(), 0);
        let aside: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("northnarrow-taken-")
            })
            .collect();
        assert_eq!(aside.len(), 1);
        assert!(
            aside[0].path().join("PROTECTED_PIDS").exists(),
            "kept whole"
        );
        // a protection that does not take: refused, nothing proven
        std::fs::remove_dir(&next).unwrap();
        let no = |_: (u64, u64)| Err("PROTECTED_INODES full".to_string());
        let e = make_next_root_with(&root, &no, &release).unwrap_err();
        assert!(e.contains("protecting") && e.contains("full"), "{e}");
    }

    /// Named test (lot 2.4b, fix round 2 of #662, N3; fix round 3, the
    /// coordinator's rule; fix round 4, P2-A): a start never reuses a
    /// directory another root filled at the pin root's name, and is never
    /// refused for it. A planted root is set aside and the name made again,
    /// protected in the handover's set and found empty — the one root it
    /// goes on with; when another root fills every directory made there
    /// before its protection (a persistent racer: three tries) the root is
    /// said UNPROVEN (signed High apart), the handover's set is NOT adopted
    /// (an unproven root never releases it), the directory the last try
    /// found filled is set aside too — the load meets an absent name — and
    /// the start goes on. The head re-made the name unprotected and loaded
    /// there (N3); fix round 2 refused the start (the host then had no new
    /// set at all); fix round 3 left the third filled directory at the
    /// name, and the load reused the maps pinned in it.
    #[test]
    fn a_leftover_start_never_reuses_a_root_it_cannot_prove_its_own() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("northnarrow-handover");
        std::fs::create_dir_all(&dir).unwrap();
        let root = d.path().join("northnarrow");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("PROTECTED_PIDS"), b"").unwrap();
        let never = |_: &Path, _: &[PinEntry]| -> Result<usize, String> { panic!("adopted") };
        let leftover = |t: Taken<usize>| match t {
            Taken::Leftover(l) => l,
            Taken::Adopted { .. } => panic!("adopted"),
        };
        // a racer filling every directory made at the name
        let fills = parking_lot::Mutex::new(0);
        let racer = |_: (u64, u64)| {
            *fills.lock() += 1;
            std::fs::write(root.join("PROTECTED_PIDS"), b"").unwrap();
            Ok(())
        };
        let released = parking_lot::Mutex::new(0);
        let release = |_: (u64, u64)| *released.lock() += 1;
        let none = |_: (u64, u64)| false;
        let proof = RootProof {
            ours: &none,
            protect: &racer,
            release: &release,
        };
        let l = leftover(take_with(&dir, &root, || Ok(manifest()), &proof, never));
        let unproven = l.root_unproven.clone().expect("unproven");
        assert!(unproven.contains("kept being made or filled"), "{unproven}");
        assert_eq!((*fills.lock(), *released.lock()), (3, 3));
        let said = l.detail(&dir);
        assert!(
            said.contains("UNPROVEN") && said.contains("never refused"),
            "{said}"
        );
        // fix round 4 (P2-A): nothing the racer filled is left at the name
        // for the load to reuse — the last filled directory set aside too,
        // kept whole with the others (evidence)
        assert!(
            antitamper_bpf::kernel_roots::symlink_metadata(&root).is_err(),
            "the load meets an absent name, never the racer's maps"
        );
        assert!(
            unproven.contains("the last one set aside") && unproven.contains("absent name"),
            "{unproven}"
        );
        let aside: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("northnarrow-taken-")
            })
            .collect();
        assert_eq!(aside.len(), 4, "the planted root and the three filled");
        assert!(
            aside
                .iter()
                .all(|e| e.path().join("PROTECTED_PIDS").exists())
        );
        let finding = l.unproven_detail().expect("signed High apart");
        assert!(
            finding.contains(&unproven) && finding.contains("never adopted nor released"),
            "{finding}"
        );
        // whatever kept the handover from being taken: a manifest that does
        // not verify proves no root either — a planted root set aside, the
        // name made again and proven, the handover's set never adopted
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("PROTECTED_PIDS"), b"").unwrap();
        let took = |_: (u64, u64)| Ok(());
        let proof = RootProof {
            ours: &none,
            protect: &took,
            release: &release,
        };
        let l = leftover(take_with(
            &dir,
            &root,
            || Err("garbage".into()),
            &proof,
            never,
        ));
        assert_eq!(l.root_unproven, None);
        assert_eq!(
            l.unproven_detail(),
            None,
            "a proven root: nothing signed apart"
        );
        assert!(l.root_set_aside.unwrap().contains("made again, protected"));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        // another boot's manifest: the same
        std::fs::write(root.join("PROTECTED_PIDS"), b"").unwrap();
        let other_boot = || {
            Ok(Manifest {
                boot_id: "another-boot".into(),
                ..manifest()
            })
        };
        let l = leftover(take_with(&dir, &root, other_boot, &proof, never));
        assert!(l.root_set_aside.is_some(), "{l:?}");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    }

    /// Named test (lot 2.4b, fix round 3 of #662, HGB — the lab's give-back
    /// lost: a root re-making the canonical name won every try of the
    /// installer's move and of the rollback's give-back). The restored agent
    /// found a verified manifest of this boot and a root that was not the
    /// predecessor's next root: it proved a root its own (set aside, made
    /// again, protected, empty) but kept the predecessor's set as a
    /// leftover — attached for good beside its own, knowing nothing of the
    /// restored watchdog, which it refused (`stat /proc/<agent>/exe`: EPERM,
    /// its witness chain EPERM): ROLLBACK INCOMPLETE, and after the next
    /// restart no agent at all. With a verified manifest and a PROVEN root
    /// the predecessor is adopted per the manifest, exactly as in a normal
    /// handover (released through `held` on this start's proof), the taken
    /// root said (signed High); an unproven root never adopts it.
    #[test]
    fn a_verified_handover_on_a_proven_root_is_adopted_and_released_on_the_proof() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("northnarrow-handover");
        std::fs::create_dir_all(&dir).unwrap();
        let root = d.path().join("northnarrow");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("PROTECTED_PIDS"), b"").unwrap();
        let none = |_: (u64, u64)| false;
        let took = |_: (u64, u64)| Ok(());
        let gone = |_: (u64, u64)| {};
        let proof = RootProof {
            ours: &none,
            protect: &took,
            release: &gone,
        };
        let pins = parking_lot::Mutex::new(0);
        let adopt = |at: &Path, listed: &[PinEntry]| -> Result<usize, String> {
            assert_eq!(at, dir.as_path());
            *pins.lock() = listed.len();
            Ok(listed.len())
        };
        let Taken::Adopted {
            manifest: m,
            predecessor,
            root_taken,
        } = take_with(&dir, &root, || Ok(manifest()), &proof, adopt)
        else {
            panic!("a verified handover on a proven root must be adopted");
        };
        assert_eq!((m.generation, predecessor, *pins.lock()), (42, 4, 4));
        let taken = root_taken.expect("the taken root said");
        assert!(
            taken.contains("is not the pin root the predecessor made")
                && taken.contains("made again, protected"),
            "{taken}"
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "proven");
        // the predecessor's own next root: adopted, nothing said
        let mut at_root = manifest();
        at_root.next_root = dir_key(&root);
        let none_said = |_: &Path, l: &[PinEntry]| -> Result<usize, String> { Ok(l.len()) };
        let Taken::Adopted { root_taken, .. } =
            take_with(&dir, &root, || Ok(at_root), &proof, none_said)
        else {
            panic!("the next root: adopted");
        };
        assert_eq!(root_taken, None);
    }

    /// Named test (lot 2.4b, fix round 3 of #662, HGB: a set of the
    /// handover kept attached beside the restored agent's refused its
    /// watchdog for good — the agent registered itself there, the watchdog
    /// only in the agent's own root). The watchdog made family in the
    /// handover's set is the holder of the watchdog's role in this start's
    /// OWN set, running the watchdog binary the agent verifies: at once, and
    /// again at each of its restarts (a new pid) — never a vacated or empty
    /// slot, never a process running another binary, never twice the same.
    /// The head made no watchdog family there.
    #[test]
    fn a_set_of_the_handover_admits_the_watchdog_this_start_s_set_admitted() {
        use FamilyStep::{Admit, Evict};
        let ours = |p: u32| p == 4242 || p == 4343;
        let at = |s: Option<u32>| move || s;
        assert_eq!(
            handover_family_step(at(Some(4242)), None, ours),
            Some(Admit(4242))
        );
        assert_eq!(handover_family_step(at(Some(4242)), Some(4242), ours), None);
        // its restart: the one made family evicted, the new holder admitted
        assert_eq!(
            handover_family_step(at(Some(4343)), Some(4242), ours),
            Some(Evict(4242))
        );
        assert_eq!(
            handover_family_step(at(Some(4343)), None, ours),
            Some(Admit(4343))
        );
        // nothing held, the holder gone, the map unread
        for slot in [Some(0), Some(antitamper_bpf::ROLE_VACATED), None] {
            assert_eq!(handover_family_step(at(slot), None, ours), None);
            // whatever the binary check would say of that word
            assert_eq!(handover_family_step(at(slot), None, |_| true), None);
        }
        // a holder running another binary: never made family
        assert_eq!(handover_family_step(at(Some(777)), None, ours), None);
        // what it does there: the pid, its role, the set's role-only inodes
        let src = include_str!("handover.rs");
        let body = &src[src.find("fn family_in(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        for call in [
            "super::register_protected_pid(Some(dir), pid)",
            "super::claim_watchdog_role(Some(dir), pid)",
            "antitamper_bpf::withdraw_role_inodes(dir)",
        ] {
            assert!(body.contains(call), "{call}");
        }
        let spawn = &src[src.find("pub fn spawn_handover_family(").unwrap()..];
        let spawn = &spawn[..spawn.find("\n}\n").unwrap()];
        assert!(
            spawn.contains("antitamper_bpf::role_slot(&root, antitamper_bpf::ROLE_SLOT_WATCHDOG)")
        );
        assert!(spawn.contains("super::ExeIdentity::of_process(p) == watchdog"));
        assert!(spawn.contains("Some(FamilyStep::Admit(p)) => match family_in(&dir, p) {"));
    }

    /// Named test (lot 2.8i, the lab of #689, round 2: a watchdog started
    /// while this start released the predecessor's set was signed
    /// `refused` — the set's `PROTECTED_PIDS` already unlinked, its
    /// directory not yet). Once the release began, a failed admission is
    /// no refusal and the thread ends; the release says so before its
    /// first unlink.
    #[test]
    fn a_failed_admission_while_the_set_is_released_is_no_refusal() {
        assert_eq!(family_failure(false, None, 7), FamilyFailure::Sign);
        assert_eq!(family_failure(false, Some(7), 7), FamilyFailure::Quiet);
        assert_eq!(family_failure(false, Some(6), 7), FamilyFailure::Sign);
        assert_eq!(family_failure(true, None, 7), FamilyFailure::Stop);
        assert_eq!(family_failure(true, Some(7), 7), FamilyFailure::Stop);
        let src = include_str!("handover.rs");
        let spawn = &src[src.find("pub fn spawn_handover_family(").unwrap()..];
        let spawn = &spawn[..spawn.find("\n}\n").unwrap()];
        assert!(spawn.contains("while !release.begun()"));
        assert!(spawn.contains("Err(why) => match family_failure(release.begun(), failed, p) {"));
        assert!(spawn.contains("FamilyFailure::Stop => {"));
        let attach = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/attach.rs"));
        let mark = attach
            .find("if let Some(r) = &release_begun {\n                r.mark();\n            }")
            .expect("the release marks itself");
        let word = attach
            .find("ho::write_state(state_path, &ho::State::Releasing(g))")
            .unwrap();
        assert!(mark < word, "said before the first unlink");
        // the handle the family thread holds is the one the release marks
        let spawn = attach
            .find("std::sync::Arc::clone(&begun),")
            .expect("the family thread's handle");
        let kept = attach
            .find("h.release_begun = release_begun.clone();")
            .expect("handed to the pending handover");
        assert!(spawn < kept && kept < mark);
    }

    /// Named test (lot 2.4b, fix round 4 of #662, P3-B: the slot was read
    /// once, before the binary check, and the watchdog made family stayed
    /// exempt in the handover's set after its exit until another was
    /// admitted — a recycled pid with it). The slot is read again after the
    /// binary check: a holder that left in between is not admitted (the
    /// role's exit vacates the slot before the pid can be freed). The one
    /// made family is evicted once the slot no longer names it — vacated,
    /// empty, another pid — or it no longer runs the watchdog binary (it
    /// exited: its `/proc/<pid>/exe` unread); an unread slot changes
    /// nothing. The head admitted on one read and never evicted an exited
    /// watchdog.
    #[test]
    fn the_watchdog_made_family_is_re_read_after_its_check_and_evicted_once_gone() {
        use FamilyStep::Evict;
        let ours = |p: u32| p == 4242;
        // the holder left between the binary check and the second read
        let reads = std::cell::Cell::new(0);
        let left = || {
            reads.set(reads.get() + 1);
            Some(if reads.get() == 1 {
                4242
            } else {
                antitamper_bpf::ROLE_VACATED
            })
        };
        assert_eq!(handover_family_step(left, None, ours), None);
        assert_eq!(reads.get(), 2, "the slot read again after the check");
        let recycled = std::cell::Cell::new(0);
        let other = || {
            recycled.set(recycled.get() + 1);
            Some(if recycled.get() == 1 { 4242 } else { 5151 })
        };
        assert_eq!(handover_family_step(other, None, |_| true), None);
        // the one made family: evicted once it no longer holds the role
        for now in [0, antitamper_bpf::ROLE_VACATED, 4343] {
            assert_eq!(
                handover_family_step(move || Some(now), Some(4242), |_| true),
                Some(Evict(4242)),
                "slot {now}"
            );
        }
        // or no longer runs the binary (exited, or a recycled pid)
        assert_eq!(
            handover_family_step(|| Some(4242), Some(4242), |_| false),
            Some(Evict(4242))
        );
        // still the holder, still the binary; an unread slot: nothing
        assert_eq!(handover_family_step(|| Some(4242), Some(4242), ours), None);
        assert_eq!(handover_family_step(|| None, Some(4242), |_| false), None);
        // the thread evicts it from the set's exemption, signed, and looks
        // for its successor at once
        let src = include_str!("handover.rs");
        let spawn = &src[src.find("pub fn spawn_handover_family(").unwrap()..];
        let spawn = spawn[..spawn.find("\n}\n").unwrap()]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let evict = spawn.find("Some(FamilyStep::Evict(p)) => {").unwrap();
        let tail = &spawn[evict..];
        let gone = tail
            .find("super::evict_protected_pid(Some(&dir), p)")
            .unwrap();
        let signed = tail.find("sink.record( \"evicted\",").unwrap();
        let reset = tail.find("done = None;").unwrap();
        let next = tail.find("continue;").unwrap();
        assert!(gone < signed && signed < reset && reset < next, "{tail}");
    }

    /// Named test (lot 2.4b, fix round 4 of #662, P3-C: the watchdog's
    /// admission into a set of the handover was a journal line only). The
    /// family thread's records — admitted, refused, evicted — are kept
    /// while the audit log is not open yet (the thread starts with the
    /// attach), then signed in their order once it is, every later one at
    /// once; past the bound the rest are counted in one signed `lost`. The
    /// thread signs each step through the sink it is handed (the attach's,
    /// opened by the start once its log is: a handle, no static), whose records are
    /// the `upgrade_handover_family` op.
    #[test]
    fn the_watchdog_s_admission_into_a_set_of_the_handover_is_signed() {
        let sink = FamilySink::new();
        sink.record("admitted", serde_json::json!({ "watchdog_pid": 1 }));
        sink.record("evicted", serde_json::json!({ "watchdog_pid": 1 }));
        let signed = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let into = Arc::clone(&signed);
        sink.open(Box::new(move |r, v| {
            into.lock().push((r, v["watchdog_pid"].as_u64()))
        }));
        assert_eq!(
            *signed.lock(),
            [("admitted", Some(1)), ("evicted", Some(1))],
            "kept, then signed in order"
        );
        sink.record("refused", serde_json::json!({ "watchdog_pid": 2 }));
        assert_eq!(signed.lock().last(), Some(&("refused", Some(2))), "at once");
        // a second open keeps the first sink
        sink.open(Box::new(|_, _| panic!("re-opened")));
        sink.record("admitted", serde_json::json!({ "watchdog_pid": 3 }));
        assert_eq!(signed.lock().len(), 4);
        // bounded before the log opens: the rest counted, signed once
        let flood = FamilySink::new();
        for p in 0..FAMILY_PENDING_MAX + 5 {
            flood.record("refused", serde_json::json!({ "watchdog_pid": p }));
        }
        let all = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let into = Arc::clone(&all);
        flood.open(Box::new(move |r, v| into.lock().push((r, v))));
        let all = all.lock();
        assert_eq!(all.len(), FAMILY_PENDING_MAX + 1);
        assert_eq!(all.last().unwrap().0, "lost");
        assert_eq!(all.last().unwrap().1["records_not_kept"], 5);
        // every step of the thread goes through the sink it is handed, signed
        // as the family op once the log is open
        let src = include_str!("handover.rs");
        let spawn = &src[src.find("pub fn spawn_handover_family(").unwrap()..];
        let spawn = spawn[..spawn.find("\n}\n").unwrap()]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for result in ["evicted", "admitted", "refused"] {
            assert!(
                spawn.contains(&format!("sink.record( \"{result}\",")),
                "{result}"
            );
        }
        let open = &src[src.find("pub fn open_family_log(").unwrap()..];
        let open = &open[..open.find("\n}\n").unwrap()];
        assert!(open.contains("Some(l) => sign(l, HANDOVER_FAMILY_OP, result, fields),"));
        assert!(open.contains("sink.open(Box::new(move |result, fields| match &log {"));
        assert_eq!(HANDOVER_FAMILY_OP, "upgrade_handover_family");
    }

    /// Named test (lot 2.4b, fix round 2 of #662, N4; fix round 3): with a
    /// handover still pending, a restart keeps the root an earlier start
    /// made and protected in the handover's set (a protected directory of
    /// that set: only the agent's family writes it) — its own pins with it,
    /// as at any restart — rather than set its own live root aside and
    /// attach one more set at every start (the head did: the sets piled
    /// up). With a verified manifest it adopts the predecessor again (a
    /// crash before the proof, as with the next root).
    #[test]
    fn a_restart_keeps_the_root_an_earlier_leftover_start_proved() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("northnarrow-handover");
        std::fs::create_dir_all(&dir).unwrap();
        let root = d.path().join("northnarrow");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("link_task_kill"), b"").unwrap();
        let mine = dir_key(&root);
        let ours = |k: (u64, u64)| k == mine;
        let untouched = |_: (u64, u64)| -> Result<(), String> { panic!("made again") };
        let gone = |_: (u64, u64)| {};
        let proof = RootProof {
            ours: &ours,
            protect: &untouched,
            release: &gone,
        };
        let adopt = |_: &Path, l: &[PinEntry]| -> Result<usize, String> { Ok(l.len()) };
        let Taken::Adopted { root_taken, .. } =
            take_with(&dir, &root, || Ok(manifest()), &proof, adopt)
        else {
            panic!("a verified manifest on the root this handover proved: adopted");
        };
        assert!(root_taken.unwrap().contains("kept"));
        assert_eq!(dir_key(&root), mine, "kept");
        assert!(root.join("link_task_kill").exists(), "its own pins with it");
        assert_eq!(
            std::fs::read_dir(d.path()).unwrap().count(),
            2,
            "nothing set aside"
        );
        // no verified manifest: kept too, never adopted
        let never = |_: &Path, _: &[PinEntry]| -> Result<usize, String> { panic!("adopted") };
        let Taken::Leftover(l) = take_with(&dir, &root, || Err("no key".into()), &proof, never)
        else {
            panic!("adopted");
        };
        assert_eq!((l.root_set_aside, l.root_unproven), (None, None));
        assert_eq!(dir_key(&root), mine, "kept");
    }

    /// Lot 2.8i (the fifth re-check of #685, P3-d): the two refusals of
    /// the predecessor's hooks every handover meets — journald's read of
    /// the agent's processes, a directory's removal on a number the
    /// installer's replaced files held — are signed with a note beside the
    /// record, in either ring; nothing else is.
    #[test]
    fn the_handover_s_known_refusals_are_signed_with_a_note() {
        use common::wire::{
            FS_OP_PTRACE_READ, FS_OP_RMDIR, FS_OP_UNLINK, FsProtectDenialRaw,
            WINDOW_EVENT_OUTSIDER_REFUSED, WindowEventRaw,
        };
        let fs = |op: u8| {
            let mut raw = <FsProtectDenialRaw as bytemuck::Zeroable>::zeroed();
            raw.operation = op;
            record_fields(9, "FS_PROTECT_EVENTS", 1, bytemuck::bytes_of(&raw))
        };
        let win = |op: u8| {
            let mut raw = <WindowEventRaw as bytemuck::Zeroable>::zeroed();
            raw.kind = WINDOW_EVENT_OUTSIDER_REFUSED;
            raw.operation = op;
            record_fields(9, "WINDOW_EVENTS", 1, bytemuck::bytes_of(&raw))
        };
        for v in [fs(FS_OP_PTRACE_READ), win(FS_OP_PTRACE_READ)] {
            assert!(v["note"].as_str().unwrap().contains("journald"), "{v}");
            assert_eq!(v["decoded"], true);
        }
        for v in [fs(FS_OP_RMDIR), win(FS_OP_RMDIR)] {
            let note = v["note"].as_str().unwrap();
            assert!(note.contains("directory's removal"), "{v}");
            assert!(note.contains("(device, inode)"), "{v}");
        }
        for v in [fs(FS_OP_UNLINK), win(FS_OP_UNLINK)] {
            assert!(v.get("note").is_none(), "{v}");
        }
        // the record itself is kept whole beside the note
        assert!(
            fs(FS_OP_RMDIR)["record"]
                .as_str()
                .unwrap()
                .contains("Rmdir")
        );
    }

    /// Named test (lot 2.4b, requirement 1): a predecessor record is
    /// signed marked as the predecessor's, decoded as this build reads its
    /// ring — a record of another size is signed as bytes and counted as
    /// undecoded; past [`DRAIN_SIGNED_MAX`] records are counted only.
    #[test]
    fn a_predecessor_record_is_signed_as_the_predecessor_s() {
        let raw = <common::wire::FsProtectDenialRaw as bytemuck::Zeroable>::zeroed();
        let bytes = bytemuck::bytes_of(&raw);
        let v = record_fields(9, "FS_PROTECT_EVENTS", 1, bytes);
        assert_eq!(v["source"], "predecessor");
        assert_eq!(v["generation"], 9);
        assert_eq!(v["decoded"], true, "{v}");
        assert!(v["record"].as_str().unwrap().contains("FsProtect"), "{v}");
        assert!(v.get("note").is_none(), "{v}");
        let v = record_fields(9, "FS_PROTECT_EVENTS", 2, &bytes[..bytes.len() - 1]);
        assert_eq!(v["decoded"], false);
        assert!(v.get("note").is_none(), "{v}");
        assert!(
            describe_record("EVENTS", bytes).is_none(),
            "not a handed-over ring"
        );
        for r in HANDOVER_RINGS {
            assert_eq!(
                ring_pin(Path::new("/r"), r),
                Path::new("/r").join(format!("ring_{r}"))
            );
        }
        let m = manifest();
        let span = Span {
            stopped_boot_ns: 1_000_000_000,
            attached_boot_ns: 4_000_000_000,
            released_boot_ns: 4_500_000_000,
        };
        let drained = DrainCount {
            total: 300,
            signed: DRAIN_SIGNED_MAX,
            undecoded: 0,
            ..Default::default()
        };
        let r = antitamper_bpf::held::Released::default();
        let ok = outcome_fields(&m, span, Ok(&r), &drained, &[], &[]);
        assert_eq!(ok["outcome"], "released");
        assert_eq!(ok["stop_to_attach_ms"], 3000);
        assert_eq!(ok["both_sets_attached_ms"], 500);
        assert_eq!(ok["predecessor_records_drained"], 300);
        assert_eq!(ok["predecessor_records_signed"], 256);
        let kept = outcome_fields(
            &m,
            Span {
                released_boot_ns: 0,
                ..span
            },
            Err("no proof"),
            &drained,
            &[],
            &[],
        );
        assert_eq!(kept["outcome"], "kept");
        assert_eq!(kept["why"], "no proof");
        assert_eq!(kept["both_sets_attached_ms"], 0);
    }
    /// Named test (lot 2.4b, the coordinator's rule "a leftover never blocks
    /// protection"): a handover directory whose manifest is corrupt (a byte
    /// changed), signed by another key, missing, or whose new root is not
    /// fresh, or whose adoption fails, is a leftover — `adopt` never called
    /// for a manifest that did not verify, nothing adopted, its entries
    /// named (foreign) — never a refused start; only a verified manifest
    /// with a fresh root reaches the adoption.
    #[test]
    fn a_corrupt_handover_manifest_leaves_a_leftover_never_a_refused_start() {
        let key = Key(ed25519_dalek::SigningKey::from_bytes(&[0x24; 32]));
        let other = Key(ed25519_dalek::SigningKey::from_bytes(&[0x25; 32]));
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("northnarrow-handover");
        std::fs::create_dir_all(dir.join("sysctl")).unwrap();
        std::fs::write(dir.join("link_task_kill"), b"").unwrap();
        std::fs::write(dir.join("sysctl/link_sysctl"), b"").unwrap();
        let root = d.path().join("northnarrow");
        let text = manifest().signed_with(&key).unwrap();
        let vk = key.verifying_key();
        let adopt_ok = |_: &Path, pins: &[PinEntry]| Ok::<usize, String>(pins.len());
        let never = |_: &Path, _: &[PinEntry]| -> Result<usize, String> {
            panic!("adopted per a manifest that did not verify")
        };
        let leftover = |t: Taken<usize>| match t {
            Taken::Leftover(l) => l,
            Taken::Adopted { .. } => panic!("adopted"),
        };

        // corrupt: one byte of an id changed
        let corrupt = text.replacen("pin link 7 ", "pin link 9 ", 1);
        let l = leftover(take_with(
            &dir,
            &root,
            || Manifest::verify(&corrupt, &vk),
            &free(),
            never,
        ));
        assert!(l.why.starts_with("its manifest: "), "{}", l.why);
        assert_eq!(l.generation, 0);
        assert_eq!(l.total, 2);
        let mut names = l.entries.clone();
        names.sort();
        assert_eq!(names, ["link_task_kill", "sysctl/link_sysctl"]);
        assert!(l.detail(&dir).contains("never adopted, never released"));
        // garbage, another key's, no file at all
        let l = leftover(take_with(
            &dir,
            &root,
            || Manifest::verify("garbage\n", &vk),
            &free(),
            never,
        ));
        assert!(l.why.starts_with("its manifest: "), "{}", l.why);
        let theirs = manifest().signed_with(&other).unwrap();
        leftover(take_with(
            &dir,
            &root,
            || Manifest::verify(&theirs, &vk),
            &free(),
            never,
        ));
        let gone = d.path().join("no-manifest");
        leftover(take(&dir, &root, &gone, Ok(Some(vk)), &free(), never));
        // no key, or a key that cannot be read
        leftover(take(&dir, &root, &gone, Ok(None), &free(), never));
        leftover(take(
            &dir,
            &root,
            &gone,
            Err("closed".into()),
            &free(),
            never,
        ));

        // a verified manifest, but a root that is not fresh: a leftover of
        // its window, the adoption never tried (fix round of #662: a root
        // the predecessor did not make, by the manifest's `next_root`; set
        // aside, the name made again). Fix round 3 (HGB): a root this start
        // then proves its own adopts the predecessor
        // (`a_verified_handover_on_a_proven_root_is_adopted_and_released_on_the_proof`)
        // — the input here is a root it cannot prove (its protection never
        // takes), which still never reaches the adoption
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("prog_planted"), b"").unwrap();
        let none = |_: (u64, u64)| false;
        let refused = |_: (u64, u64)| Err::<(), String>("PROTECTED_INODES full".into());
        let gone = |_: (u64, u64)| {};
        let unprovable = RootProof {
            ours: &none,
            protect: &refused,
            release: &gone,
        };
        let l = leftover(take_with(
            &dir,
            &root,
            || Manifest::verify(&text, &vk),
            &unprovable,
            never,
        ));
        assert_eq!(l.generation, 42);
        assert!(l.root_unproven.is_some(), "{l:?}");
        // fix round 4 (P2-A): nothing left at the name for the load to reuse
        assert!(std::fs::symlink_metadata(&root).is_err(), "{l:?}");
        // the predecessor's own next root from here on (made again: the
        // unproven start left the name absent)
        std::fs::create_dir_all(&root).unwrap();
        let mut m = manifest();
        m.next_root = dir_key(&root);
        let ours = m.signed_with(&key).unwrap();
        // the adoption failing: a leftover too
        let l = leftover(take_with(
            &dir,
            &root,
            || Manifest::verify(&ours, &vk),
            &free(),
            |_: &Path, _: &[PinEntry]| Err::<usize, String>("held refused".into()),
        ));
        assert!(l.why.contains("held refused"), "{}", l.why);
        // the one way in: verified, fresh, adopted
        match take_with(
            &dir,
            &root,
            || Manifest::verify(&ours, &vk),
            &free(),
            adopt_ok,
        ) {
            Taken::Adopted {
                manifest,
                predecessor,
                root_taken,
            } => {
                assert_eq!(manifest.generation, 42);
                assert_eq!(predecessor, 4);
                assert_eq!(root_taken, None, "the predecessor's next root");
            }
            Taken::Leftover(l) => panic!("{}", l.why),
        }
        // the installer reads the leftover's word
        let alone = State::Alone(0, l.why.clone());
        assert_eq!(State::parse(&alone.line()), Some(alone));
    }

    /// Named test (lot 2.4b, the coordinator's rule "the window outlasts the
    /// new agent's load"): the successor renews only the heartbeat of the
    /// manifest's window, never its deadline nor its first grant (the 600 s
    /// cap stays its bound), never backwards; another window, an empty slot
    /// or a deadline reached stop the renewals, said in the signed record.
    #[test]
    fn the_successor_renews_only_the_heartbeat_of_its_manifest_s_window() {
        const S: u64 = 1_000_000_000;
        let slot = common::wire::FsGrantV2 {
            nonce: 7,
            root_tgid: 900,
            generation: 42,
            expires_boot_ns: 600 * S,
            root_start_ticks: 5,
            heartbeat_boot_ns: 30 * S,
            first_grant_boot_ns: 1,
        };
        let r = renewed_heartbeat(slot, 42, 80 * S).unwrap();
        assert_eq!(r.heartbeat_boot_ns, 80 * S);
        assert_eq!(
            common::wire::FsGrantV2 {
                heartbeat_boot_ns: slot.heartbeat_boot_ns,
                ..r
            },
            slot,
            "only the heartbeat moves"
        );
        // a cleared grant (nonce 0) keeping the window's number: no window
        let cleared = common::wire::FsGrantV2 { nonce: 0, ..slot };
        assert!(
            renewed_heartbeat(cleared, 42, 80 * S)
                .unwrap_err()
                .contains("holds no window")
        );
        // never backwards
        assert_eq!(
            renewed_heartbeat(slot, 42, 10 * S)
                .unwrap()
                .heartbeat_boot_ns,
            30 * S
        );
        assert!(
            renewed_heartbeat(slot, 43, 80 * S)
                .unwrap_err()
                .contains("not the manifest's 43")
        );
        assert!(
            renewed_heartbeat(slot, 42, 600 * S)
                .unwrap_err()
                .contains("deadline")
        );
        let empty = common::wire::FsGrantV2::default();
        assert!(renewed_heartbeat(empty, 0, 80 * S).is_err());
        // the record
        let mut n = Renewals::default();
        assert!(n.note(80 * S, renewed_heartbeat(slot, 42, 80 * S)));
        assert!(n.note(85 * S, renewed_heartbeat(slot, 42, 85 * S)));
        assert!(!n.note(600 * S, renewed_heartbeat(slot, 42, 600 * S)));
        assert_eq!(
            (n.count, n.first_boot_ns, n.last_boot_ns),
            (2, 80 * S, 85 * S)
        );
        assert_eq!(n.expires_boot_ns, 600 * S);
        let f = n.fields();
        assert_eq!(f["count"], 2);
        assert!(f["stopped"].as_str().unwrap().contains("deadline"));
        // a set that is not there: refused, never a panic
        let d = tempfile::tempdir().unwrap();
        assert!(renew_predecessor_window(d.path(), 42, 80 * S).is_err());
        let w = WindowRenewal::start(d.path().to_path_buf(), 42);
        std::thread::sleep(std::time::Duration::from_millis(200));
        let seen = w.finish();
        assert_eq!(seen.count, 0);
        assert!(seen.stopped.is_some());
    }
}
