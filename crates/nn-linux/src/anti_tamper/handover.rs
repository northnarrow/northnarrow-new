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
//! A manifest that does not verify adopts nothing: the predecessor's set
//! stays attached, the new start refuses to release it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use antitamper_bpf::held::{ObjKind, PinEntry};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

use crate::keys::Signer;

/// Where the old agent writes the signed manifest (the agent's evidence
/// directory: it survives the upgrade, the new agent reads it).
pub const MANIFEST_PATH: &str = "/var/lib/northnarrow/handover.manifest";

/// The manifest's first line.
const MAGIC: &str = "northnarrow-handover 1";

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
        let mut out = format!(
            "{MAGIC}\ngeneration {}\nstopped_boot_ns {}\nagent_pid {}\n",
            self.generation, self.stopped_boot_ns, self.agent_pid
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
            pins,
        })
    }
}

/// Lot 2.4b (the old agent, before its controlled stop with successors
/// registered): the set pinned at `root`, signed and written to `path`
/// (replaced atomically, root's only), its handed-over rings pinned there
/// first ([`pin_rings`]). The manifest written, or why not — then the stop
/// is refused: no handover without it.
pub fn write_for_stop(root: &Path, generation: u64, path: &Path) -> Result<Manifest, String> {
    let signer = SIGNER
        .get()
        .ok_or("the agent's key is not held by this start: no manifest can be signed")?;
    // requirement 1: the rings first, so the manifest names them
    pin_rings(root)?;
    let pins = antitamper_bpf::held::inventory(root)
        .map_err(|e| format!("the pins of {}: {e:#}", root.display()))?;
    let m = Manifest {
        generation,
        stopped_boot_ns: super::trusted_installer::boottime_ns(),
        agent_pid: std::process::id(),
        pins,
    };
    let text = m.signed_with(signer.as_ref())?;
    antitamper_bpf::atomic_file::replace(path, text.as_bytes(), 0o600)
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    Ok(m)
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

/// How many of the predecessor's records are signed one by one; the rest
/// are counted, and the count is signed in the handover record.
pub const DRAIN_SIGNED_MAX: u64 = 256;

/// The ids of this start's rings an upgrade hands over, by name (the load
/// records them: `bpf_defense::BpfGuard::remember_loaded_maps`).
static RING_IDS: std::sync::Mutex<Vec<(String, u32)>> = std::sync::Mutex::new(Vec::new());

/// Record the id of a loaded map, if it is one of [`HANDOVER_RINGS`].
pub fn remember_ring(name: &str, id: u32) {
    if HANDOVER_RINGS.contains(&name) {
        let mut ids = RING_IDS.lock().unwrap_or_else(|p| p.into_inner());
        ids.retain(|(n, _)| n != name);
        ids.push((name.to_string(), id));
    }
}

/// The pin of the ring `name` in `root`.
pub fn ring_pin(root: &Path, name: &str) -> PathBuf {
    root.join(format!("{RING_PIN_PREFIX}{name}"))
}

/// Lot 2.4b (requirement 1, the old agent before its stop): pin each of
/// its handed-over rings by id in `root` (a pin there already is replaced:
/// a restart's), so the manifest names them and the successor drains what
/// the old set's hooks record until it releases them. Each ring not pinned
/// is said; none known (`RING_IDS` empty) is an error — no handover would
/// keep the records.
pub fn pin_rings(root: &Path) -> Result<Vec<String>, String> {
    let ids = RING_IDS.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if ids.is_empty() {
        return Err("no ring of this start is known: its records would be lost".to_string());
    }
    let mut pinned = Vec::new();
    for (name, id) in ids {
        let path = ring_pin(root, &name);
        let _ = std::fs::remove_file(&path);
        let md = aya::maps::MapData::from_id(id).map_err(|e| format!("the ring {name}: {e}"))?;
        md.pin(&path)
            .map_err(|e| format!("pinning the ring {name}: {e}"))?;
        pinned.push(name);
    }
    Ok(pinned)
}

/// How far the handover went ([`STATE_PATH`], one line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// This start attached (its set pinned in the fresh root) with the
    /// predecessor's set adopted.
    Attached(u64),
    /// The proof made: the predecessor's pins are being released.
    Releasing(u64),
    /// Released: only this start's set is attached.
    Released(u64),
    /// Not released (why): the predecessor's set stays enforcing.
    Kept(u64, String),
}

impl State {
    /// Its line.
    pub fn line(&self) -> String {
        match self {
            State::Attached(g) => format!("attached {g}\n"),
            State::Releasing(g) => format!("releasing {g}\n"),
            State::Released(g) => format!("released {g}\n"),
            State::Kept(g, why) => format!("kept {g} {}\n", why.replace('\n', " ")),
        }
    }

    /// The state a line says, `None` for another text.
    pub fn parse(text: &str) -> Option<State> {
        let line = text.lines().next()?;
        let mut w = line.splitn(3, ' ');
        let (word, g) = (w.next()?, w.next()?.parse::<u64>().ok()?);
        Some(match word {
            "attached" => State::Attached(g),
            "releasing" => State::Releasing(g),
            "released" => State::Released(g),
            "kept" => State::Kept(g, w.next().unwrap_or("").to_string()),
            _ => return None,
        })
    }

    /// The window's generation.
    pub fn generation(&self) -> u64 {
        match self {
            State::Attached(g) | State::Releasing(g) | State::Released(g) | State::Kept(g, _) => *g,
        }
    }
}

/// Write `state` to `path` (replaced atomically, root-readable: the
/// installer reads it).
pub fn write_state(path: &Path, state: &State) -> Result<(), String> {
    antitamper_bpf::atomic_file::replace(path, state.line().as_bytes(), 0o644)
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

/// The state at `path` — root's own regular file only, else `None`.
pub fn read_state(path: &Path) -> Option<State> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).ok()?;
    if !m.file_type().is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > 4096 {
        return None;
    }
    State::parse(&std::fs::read_to_string(path).ok()?)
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

/// The most entries [`fresh_root`] reads.
const FRESH_WALK_MAX: usize = 4096;

/// Lot 2.4b (requirement 4, "the new root fresh"): with a handover of the
/// window `generation` pending, this start pins into `root` only when it
/// holds no object — absent, or directories only (an empty lock the
/// installer left) — or when `state` says an earlier start of this same
/// handover attached there (a crash between its attach and its release:
/// the maps are that start's own). Anything else is a root this start did
/// not make: it refuses to reuse its maps (why).
pub fn fresh_root(root: &Path, generation: u64, state: Option<&State>) -> Result<(), String> {
    let entries = match entries_below(root) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", root.display())),
    };
    if entries.is_empty() {
        return Ok(());
    }
    match state {
        Some(State::Attached(g) | State::Releasing(g)) if *g == generation => Ok(()),
        _ => Err(format!(
            "{} holds {} object(s) no start of this handover (window {generation}) pinned \
             (e.g. {}): its maps are not reused",
            root.display(),
            entries.len(),
            entries[0].display()
        )),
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
    /// Of them, signed one by one ([`DRAIN_SIGNED_MAX`]).
    pub signed: u64,
    /// Of them, of a size this build does not decode (signed as bytes).
    pub undecoded: u64,
}

/// One predecessor record of the ring `ring`, decoded as this build reads
/// that ring's records (`None`: another size), for its signed record —
/// marked as the predecessor's. The self-test's expected denial is NEVER
/// consulted here: a refusal by the predecessor's hooks is no proof of
/// this start's (`agent/src/boot/deny_selftest.rs`, `handover_proof`).
pub fn describe_record(ring: &str, bytes: &[u8]) -> Option<String> {
    use common::wire::{BpfSyscallRaw, FsProtectDenialRaw, WindowEventRaw};
    use nn_model::Event;
    fn one<T: bytemuck::Pod>(bytes: &[u8]) -> Option<String>
    where
        for<'a> Event: From<&'a T>,
    {
        let raw = bytemuck::try_from_bytes::<T>(bytes).ok()?;
        let mut s = format!("{:?}", Event::from(raw));
        s.truncate(1024);
        Some(s)
    }
    match ring {
        "FS_PROTECT_EVENTS" => one::<FsProtectDenialRaw>(bytes),
        "BPF_SYSCALL_EVENTS" => one::<BpfSyscallRaw>(bytes),
        "WINDOW_EVENTS" => one::<WindowEventRaw>(bytes),
        _ => None,
    }
}

/// The signed fields of one drained record (`n`: its rank in the drain).
pub fn record_fields(generation: u64, ring: &str, n: u64, bytes: &[u8]) -> serde_json::Value {
    let (decoded, detail) = match describe_record(ring, bytes) {
        Some(d) => (true, d),
        None => (false, hex::encode(&bytes[..bytes.len().min(256)])),
    };
    serde_json::json!({
        "source": "predecessor",
        "generation": generation,
        "ring": ring,
        "rank": n,
        "decoded": decoded,
        "record": detail,
    })
}

/// The predecessor's rings, opened read from their adopted pins.
pub struct Drain {
    generation: u64,
    rings: Vec<(String, aya::maps::RingBuf<aya::maps::MapData>)>,
    /// Rings named by the manifest that could not be opened (why).
    pub unopened: Vec<String>,
    pub count: DrainCount,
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
        }
    }

    /// How many rings are open.
    pub fn rings(&self) -> usize {
        self.rings.len()
    }

    /// Read every record the rings hold now, each one signed (the first
    /// [`DRAIN_SIGNED_MAX`]) or counted.
    pub fn drain(&mut self, sign_one: &mut dyn FnMut(serde_json::Value)) {
        for (name, rb) in &mut self.rings {
            while let Some(item) = rb.next() {
                self.count.total += 1;
                let bytes: &[u8] = &item;
                if describe_record(name, bytes).is_none() {
                    self.count.undecoded += 1;
                }
                if self.count.signed < DRAIN_SIGNED_MAX {
                    self.count.signed += 1;
                    sign_one(record_fields(
                        self.generation,
                        name,
                        self.count.total,
                        bytes,
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn the_handover_manifest_is_the_old_agent_s_signed_one() {
        let key = Key(ed25519_dalek::SigningKey::from_bytes(&[0x24; 32]));
        let other = Key(ed25519_dalek::SigningKey::from_bytes(&[0x25; 32]));
        let m = manifest();
        let text = m.signed_with(&key).unwrap();
        let got = Manifest::verify(&text, &key.verifying_key()).unwrap();
        let mut sorted = m.clone();
        sorted.pins.sort();
        assert_eq!(got, sorted);
        assert!(
            text.starts_with("northnarrow-handover 1\ngeneration 42\n"),
            "{text}"
        );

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

    /// Named test (lot 2.4b): no manifest is written without the agent's
    /// key held by this start (none is installed in a unit test).
    #[test]
    fn no_manifest_without_the_agent_s_key() {
        let dir = std::env::temp_dir().join(format!("nn-handover-m-{}", std::process::id()));
        let e = write_for_stop(&dir, 1, &dir.join("m")).unwrap_err();
        assert!(e.contains("key is not held"), "{e}");
        assert!(!dir.join("m").exists());
    }

    /// Named test (lot 2.4b, B4): the state the installer waits on, line
    /// by line; another text is no state.
    #[test]
    fn the_handover_state_is_one_line_the_installer_reads() {
        for st in [
            State::Attached(7),
            State::Releasing(7),
            State::Released(7),
            State::Kept(7, "the self-test: inconclusive\n(timeout)".into()),
        ] {
            let line = st.line();
            assert!(
                line.ends_with('\n') && line.matches('\n').count() == 1,
                "{line:?}"
            );
            let back = State::parse(&line).unwrap();
            assert_eq!(back.generation(), 7);
            if let State::Kept(_, why) = &back {
                assert!(why.contains("inconclusive") && !why.contains('\n'));
            } else {
                assert_eq!(back, st);
            }
        }
        assert_eq!(State::parse("released x\n"), None);
        assert_eq!(State::parse("gone 7\n"), None);
        assert_eq!(State::parse(""), None);
    }

    /// Named test (lot 2.4b, requirement 4): the new root is fresh — absent
    /// or directories only — or the one an earlier start of the SAME
    /// handover attached at (a crash between its attach and its release);
    /// a root holding objects otherwise (planted while the canonical root
    /// was moved aside) is refused, its maps never reused.
    #[test]
    fn the_new_root_is_fresh_or_this_handover_s_own() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("northnarrow");
        assert!(fresh_root(&root, 5, None).is_ok(), "absent");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        assert!(fresh_root(&root, 5, None).is_ok(), "directories only");
        std::fs::write(root.join("sub/FS_GRANTS"), "").unwrap();
        let e = fresh_root(&root, 5, None).unwrap_err();
        assert!(e.contains("not reused") && e.contains("FS_GRANTS"), "{e}");
        assert!(fresh_root(&root, 5, Some(&State::Attached(5))).is_ok());
        assert!(fresh_root(&root, 5, Some(&State::Releasing(5))).is_ok());
        assert!(fresh_root(&root, 5, Some(&State::Attached(4))).is_err());
        assert!(fresh_root(&root, 5, Some(&State::Released(5))).is_err());
        assert!(fresh_root(&root, 5, Some(&State::Kept(5, String::new()))).is_err());
        // a start that cannot prove itself drops its own pins, the
        // directories stay (the unit's lock)
        std::fs::write(root.join("link_x"), "").unwrap();
        let (n, left) = drop_own_pins(&root);
        assert_eq!((n, left.len()), (2, 0));
        assert!(root.join("sub").is_dir());
        assert!(fresh_root(&root, 5, None).is_ok());
        assert_eq!(drop_own_pins(&d.path().join("absent")), (0, vec![]));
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
        let v = record_fields(9, "FS_PROTECT_EVENTS", 2, &bytes[..bytes.len() - 1]);
        assert_eq!(v["decoded"], false);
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
}
