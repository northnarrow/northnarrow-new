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
/// (replaced atomically, root's only). The manifest written, or why not —
/// then the stop is refused: no handover without it.
pub fn write_for_stop(root: &Path, generation: u64, path: &Path) -> Result<Manifest, String> {
    let signer = SIGNER
        .get()
        .ok_or("the agent's key is not held by this start: no manifest can be signed")?;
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
}
