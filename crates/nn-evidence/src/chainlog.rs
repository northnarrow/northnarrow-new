//! BUG-026 — shared rotating, signed, hash-chained append-only log.
//!
//! Every NorthNarrow on-disk audit artifact (FIM drift/baseline,
//! NetFlow, canary access/registry, the admin audit log) is the same
//! shape: a JSONL file where each line carries `prev_hash` →
//! `entry_hash` = `SHA-256(prev_hash_bytes ‖ canonical_json(line minus
//! entry_hash+agent_sig))` → `agent_sig` = `Ed25519(entry_hash)`, the
//! first line rooted at [`crate::audit::GENESIS_PREV_HASH`]. That gives
//! tamper-evidence *within* a file but **roots every file at GENESIS**,
//! so a file deleted wholesale still "verifies" — and nothing caps the
//! file, so it grows without bound (BUG-026: `fim_drift.jsonl` hit
//! 1.7 GB). This module is the shared primitive that fixes both: it
//! **rotates with a seal + meta-chain** so the *file sequence* is one
//! continuous chain, and bounds total disk with a size cap + retention.
//!
//! ## On-disk format contract (PERSISTENT — versioned)
//!
//! A chainlog directory holds, for an active path `<base>` (e.g.
//! `/var/lib/northnarrow/netflow.jsonl`):
//! - the **active file** `<base>` — open, no terminator yet;
//! - **sealed archives** `<base>.NNNNNN` (zero-padded monotonic seq),
//!   each ending in exactly one **terminator** line;
//! - a **manifest** `<base>.manifest.jsonl` — itself a chain — with one
//!   row per rotation ([`ManifestEvent::Rotated`]) and per retention
//!   drop ([`ManifestEvent::Evicted`]), and the active file's checkpoints
//!   ([`ManifestEvent::ActiveCheckpoint`], external audit NN-AUD-109).
//!
//! Three line kinds, all chained + signed:
//! - **data line** — [`ChainLine<P>`]: the payload `P` flattened inline
//!   plus `fmt_ver?`,`prev_hash`,`entry_hash`,`agent_sig`. `fmt_ver` is
//!   ABSENT on legacy pre-BUG-026 lines (so they still verify
//!   byte-for-byte), [`CHAINLOG_FMT_V2`] on the lines written up to lab
//!   PR 204 and [`CHAINLOG_FMT_V3`] on new lines.
//! - **terminator line** — [`TerminatorLine`]: identified by its
//!   `rotate` key (a data line never has one). Its `prev_hash` is the
//!   sealed file's last data line's `entry_hash`; its `entry_hash`
//!   becomes the **meta-chain link**.
//! - **manifest line** — `ChainLine<`[`ManifestEntry`]`>`.
//!
//! **Meta-chain:** only seq-0's first line roots at GENESIS. Every later
//! file's first data line uses `prev_hash` = the *previous* file's
//! terminator `entry_hash`. So [`verify_log_set`] verifies the whole
//! sequence end-to-end and a missing/forged file breaks the link.
//!
//! **Versioning:** the terminator, the manifest entry, and the data
//! envelope each carry an `fmt_ver`, so the on-disk shape can evolve
//! without breaking already-rotated files (a verifier dispatches on it).
//! External audit EVD-007/EVD-008 (lab PR 204): v1/v2 lines are signed over
//! `SHA-256(prev_hash ‖ json)`, the same for every log and line type; v3
//! lines over `SHA-256(domain ‖ prev_hash ‖ json)` with a domain per log
//! ([`ChainPayload::KIND`]) and line type ([`LineRole`]), and must be
//! byte-canonical ([`CHAINLOG_FMT_V3`]). The writer writes v3 only; the old
//! lines keep verifying with their own pre-image, and none may follow a v3
//! line.
//!
//! ## Anti-tamper interaction (the reason rotation is not a plain rename)
//!
//! The state logs are in `PROTECTED_INODES` and `/var/lib/northnarrow`
//! is `chattr +i`. The agent is *caller-exempt* from its own
//! `inode_protect` LSM deny (it is in `PROTECTED_PIDS`), so it may
//! rename/unlink/create these inodes — but `chattr +i` on the directory
//! blocks dir-entry mutation for everyone. Rotation therefore lifts the
//! directory immutability for the rename/create/unlink, via the
//! [`ProtectionManager`] hook, which MUST restore `+i` on every exit
//! path (fail-safe) and which boot re-asserts idempotently. Logs that
//! are NOT under the protected dir (e.g. `combat-audit.jsonl`) use the
//! [`NoProtection`] manager — no dance.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{error, warn};

use crate::audit::GENESIS_PREV_HASH;
use crate::chain_host::{ChainHost, ChainSigner, Open, StdHost};
use crate::clock::{Clock, SystemClock, stamp};

/// On-disk format of the lines written before lab PR 204 (BUG-026). A v1
/// line (the legacy flat line, NO `fmt_ver`) and a v2 line are read and
/// verified with the untagged pre-image they were signed with; never
/// written again.
pub const CHAINLOG_FMT_V2: u32 = 2;

/// External audit EVD-007, EVD-008, EVD-023 (NN-AUD-273, NN-AUD-274,
/// NN-AUD-427, lab PR 204): the format this module writes, for data lines,
/// terminators and manifest lines alike. Its pre-image is
/// `SHA-256(domain ‖ prev_hash ‖ json)` with `domain` =
/// `northnarrow/chainlog/<kind>/<role>/v3\0` ([`chain_domain`]): `<kind>` the
/// log ([`ChainPayload::KIND`]), `<role>` the line type ([`LineRole`]). The
/// same agent key signs every log, and a line signed for one log or one line
/// type no longer verifies in another. A v3 line must also be byte-canonical:
/// the verifier re-serialises the decoded line, hash and signature included,
/// and the result must be the bytes on disk ([`LogSetError::NonCanonicalLine`];
/// a key added, a key order or a spelling of a value the writer does not
/// produce is refused, where the hash alone covered only the modelled fields).
/// Once a set holds a v3 line, a later line in the old format is refused
/// ([`LogSetError::LegacyAfterV3`]).
pub const CHAINLOG_FMT_V3: u32 = 3;

/// The payload of one rotating log. External audit EVD-008 (NN-AUD-274, lab
/// PR 204).
pub trait ChainPayload {
    /// The log's name in every v3 pre-image ([`chain_domain`]). PERSISTENT:
    /// part of the signed bytes of every line written, `[a-z0-9_]`, 3 to 32
    /// characters, never given to another payload type.
    const KIND: &'static str;
}

/// The line types of a rotating log, each signed under its own domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineRole {
    /// [`ChainLine`].
    Data,
    /// [`TerminatorLine`].
    Terminator,
    /// [`ManifestLine`].
    Manifest,
}

impl LineRole {
    pub fn as_str(self) -> &'static str {
        match self {
            LineRole::Data => "data",
            LineRole::Terminator => "terminator",
            LineRole::Manifest => "manifest",
        }
    }
}

/// The v3 pre-image prefix of a `role` line of the log `kind`:
/// `northnarrow/chainlog/<kind>/<role>/v3\0`. At least 33 bytes, so it never
/// lines up with an untagged pre-image (32 bytes of `prev_hash`, then the
/// row's `{`), and distinct from the flat chains'
/// (`northnarrow/audit/v2\0`, `northnarrow/canary-…`).
pub fn chain_domain(kind: &str, role: LineRole) -> Result<Vec<u8>> {
    let ok = (3..=32).contains(&kind.len())
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !ok {
        return Err(anyhow!(
            "chain log kind {kind:?} is not 3 to 32 characters of [a-z0-9_]"
        ));
    }
    Ok(format!("northnarrow/chainlog/{kind}/{}/v3\0", role.as_str()).into_bytes())
}

/// Which pre-image a line was signed with, from its version field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreImage {
    /// v1/v2: `SHA-256(prev_hash ‖ json)`, untagged.
    Legacy,
    /// [`CHAINLOG_FMT_V3`].
    V3,
}

fn pre_image(fmt_ver: Option<u32>) -> std::result::Result<PreImage, String> {
    match fmt_ver {
        None | Some(0..=CHAINLOG_FMT_V2) => Ok(PreImage::Legacy),
        Some(CHAINLOG_FMT_V3) => Ok(PreImage::V3),
        Some(v) => Err(format!(
            "fmt_ver {v}: a format this reader does not know (it reads up to {CHAINLOG_FMT_V3})"
        )),
    }
}

/// Width of the zero-padded archive sequence suffix (`.NNNNNN`).
const SEQ_WIDTH: usize = 6;

// ── on-disk line types (the persistent contract) ────────────────────

/// A data line: payload `P` flattened inline + the chain fields.
///
/// `entry_hash`/`agent_sig` are empty strings during hashing (matching
/// the legacy `audit::compute_entry_hash` pre-image), then filled.
/// `fmt_ver` is skipped when `None` so a legacy line round-trips to the
/// exact bytes it was written with.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainLine<P> {
    #[serde(flatten)]
    pub payload: P,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fmt_ver: Option<u32>,
    pub prev_hash: String,
    pub entry_hash: String,
    pub agent_sig: String,
}

/// The seal written as the final line of a rotated file. Identified on
/// read by its `rotate` key (no data/manifest line has one).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminatorLine {
    /// Seal payload. Boxed in its own object so the `rotate` key is the
    /// unambiguous "this is a terminator" marker.
    pub rotate: RotateTerminator,
    pub ts: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub agent_sig: String,
}

/// Versioned seal body. `this_seq` is the archive number this file
/// becomes; `next_seq` is the file that continues the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateTerminator {
    pub fmt_ver: u32,
    pub this_seq: u64,
    pub next_seq: u64,
    pub record_count: u64,
    pub bytes: u64,
}

/// One manifest row (carried as a `ChainLine<ManifestEntry>` payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub fmt_ver: u32,
    pub ts: String,
    pub event: ManifestEvent,
}

/// A rotation or a retention eviction. `terminator_hash` lets the
/// verifier corroborate a sealed file (Rotated) or prove a now-absent
/// file was authentically dropped, not tampered (Evicted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ManifestEvent {
    Rotated {
        seq: u64,
        terminator_hash: String,
        bytes: u64,
        records: u64,
    },
    Evicted {
        seq: u64,
        terminator_hash: String,
    },
    /// A torn trailing fragment was truncated from a chain file at boot
    /// (crash recovery). Recorded so the truncation of a signed log is
    /// ATTESTED, not silent — a tamper-evident log must distinguish a
    /// legitimate repair from an attacker shrinking the file. Advisory to
    /// the verifier (not an eviction); the manifest line is itself
    /// signed + chained like any other.
    TornTailRepaired {
        /// Which file under this log: `"active"` or `"manifest"`.
        role: String,
        /// Offset the intact chain ended at (file truncated to here).
        recovered_len: u64,
        /// Bytes discarded (`file_size - recovered_len`).
        dropped_bytes: u64,
        /// SHA-256 (hex) of the discarded bytes.
        dropped_sha256: String,
    },
    /// External audit NN-AUD-110: the tail line adopted at open is
    /// well-formed and its hash recomputes, but it could not be fully
    /// verified (`reason`: its signature does not match this agent's key,
    /// or too many trailing lines failed verification to cut them all).
    /// It was kept, not truncated; the verifier will flag it if forged.
    TailUnverified {
        /// `"active"` or `"manifest"`.
        role: String,
        entry_hash: String,
        reason: String,
    },
    /// External audit NN-AUD-115: a rotation found a name it did not create
    /// at the archive slot `seq` and archived into the next free slot
    /// instead. The foreign entry is left in place, untouched
    /// (`entry_type`: `file`, `symlink`, `dir` or `other`; `bytes`: its
    /// lstat size).
    ForeignArchive {
        seq: u64,
        entry_type: String,
        bytes: u64,
    },
    /// External audit NN-AUD-109: the active file of generation `seq` (the
    /// archive seq it becomes when sealed) held a line with `tail_hash`
    /// ending at offset `bytes`. Written every [`CHECKPOINT_EVERY_RECORDS`]
    /// records, every [`CHECKPOINT_EVERY_SECS`] while records arrive, and
    /// when the log opens a non-empty active file. [`verify_log_set`] and
    /// the boot check require each checkpoint to be reachable: an active
    /// file deleted, emptied or cut below it is found.
    ActiveCheckpoint {
        seq: u64,
        bytes: u64,
        tail_hash: String,
    },
}

/// A manifest line: the entry nested under `manifest` (keyed, like the
/// terminator's `rotate`) so the manifest's own `fmt_ver` never
/// collides with a flattened data payload's fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestLine {
    pub manifest: ManifestEntry,
    pub prev_hash: String,
    pub entry_hash: String,
    pub agent_sig: String,
}

// ── hashing / signing (shared pre-image rule) ───────────────────────

/// One line type of a rotating log: its chain fields and the version field
/// that selects its pre-image.
trait Frame: Serialize {
    const ROLE: LineRole;
    fn fmt_ver(&self) -> Option<u32>;
    fn prev(&self) -> &str;
    /// `(entry_hash, agent_sig)`.
    fn seal(&self) -> (&str, &str);
    fn seal_mut(&mut self) -> (&mut String, &mut String);
}

impl<P: Serialize> Frame for ChainLine<P> {
    const ROLE: LineRole = LineRole::Data;
    fn fmt_ver(&self) -> Option<u32> {
        self.fmt_ver
    }
    fn prev(&self) -> &str {
        &self.prev_hash
    }
    fn seal(&self) -> (&str, &str) {
        (&self.entry_hash, &self.agent_sig)
    }
    fn seal_mut(&mut self) -> (&mut String, &mut String) {
        (&mut self.entry_hash, &mut self.agent_sig)
    }
}

impl Frame for TerminatorLine {
    const ROLE: LineRole = LineRole::Terminator;
    fn fmt_ver(&self) -> Option<u32> {
        Some(self.rotate.fmt_ver)
    }
    fn prev(&self) -> &str {
        &self.prev_hash
    }
    fn seal(&self) -> (&str, &str) {
        (&self.entry_hash, &self.agent_sig)
    }
    fn seal_mut(&mut self) -> (&mut String, &mut String) {
        (&mut self.entry_hash, &mut self.agent_sig)
    }
}

impl Frame for ManifestLine {
    const ROLE: LineRole = LineRole::Manifest;
    fn fmt_ver(&self) -> Option<u32> {
        Some(self.manifest.fmt_ver)
    }
    fn prev(&self) -> &str {
        &self.prev_hash
    }
    fn seal(&self) -> (&str, &str) {
        (&self.entry_hash, &self.agent_sig)
    }
    fn seal_mut(&mut self) -> (&mut String, &mut String) {
        (&mut self.entry_hash, &mut self.agent_sig)
    }
}

/// The digest a line of the log `kind` is signed over: `SHA-256(prev_hash
/// ‖ json)` for a v1/v2 line, `SHA-256(domain ‖ prev_hash ‖ json)` for a v3
/// one ([`CHAINLOG_FMT_V3`]), `json` the line with `entry_hash` and
/// `agent_sig` empty, `prev_hash` its own.
///
/// External audit EVD-023 (NN-AUD-427, lab PR 204): a line that still
/// carries its `entry_hash` or `agent_sig` is an error, in every build — the
/// rule was a comment, and a caller that forgot to clear them hashed a
/// pre-image no verifier reproduces.
fn chain_digest<T: Frame>(line: &T, kind: &str) -> Result<[u8; 32]> {
    let (hash, sig) = line.seal();
    if !hash.is_empty() || !sig.is_empty() {
        return Err(anyhow!(
            "chain pre-image carries its own entry_hash or agent_sig: refused"
        ));
    }
    let domain = match pre_image(line.fmt_ver()).map_err(|e| anyhow!(e))? {
        PreImage::Legacy => None,
        PreImage::V3 => Some(chain_domain(kind, T::ROLE)?),
    };
    let prev = hex::decode(line.prev()).map_err(|e| anyhow!("prev_hash not hex: {e}"))?;
    let json = serde_json::to_vec(line).map_err(|e| anyhow!("serialising chain pre-image: {e}"))?;
    let mut h = Sha256::new();
    if let Some(d) = &domain {
        h.update(d);
    }
    h.update(&prev);
    h.update(&json);
    Ok(h.finalize().into())
}

/// Hash and sign `line` (its seal empty) for the log `kind`, in the format
/// its version field names.
fn seal_line<T: Frame, K: ChainSigner>(mut line: T, key: &K, kind: &str) -> Result<T> {
    let digest = chain_digest(&line, kind)?;
    let (hash, sig) = line.seal_mut();
    *hash = hex::encode(digest);
    *sig = B64.encode(key.sign(&digest).to_bytes());
    Ok(line)
}

/// Why one line of a rotating log does not verify on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LineFault {
    /// It does not decode as its line type, names a format this reader does
    /// not know, or its `prev_hash` is not hex.
    Malformed(String),
    EntryHash {
        recomputed: String,
        stored: String,
    },
    /// `agent_sig` is not 64 bytes of base64.
    SigMalformed(String),
    /// The signature does not verify with the key. The hash is checked
    /// first and recomputed: the line is as it was written, signed by
    /// another key or forged. Its seal and link, for the boot check's class
    /// and extent (lab PR 256, [`verify_recent`]).
    SigInvalid(LineOk),
    /// External audit EVD-007: a v3 line whose hash and signature verify but
    /// whose bytes are not its canonical serialisation.
    NonCanonical,
}

/// A line that verified on its own (its link is the caller's).
#[derive(Debug, Clone, PartialEq, Eq)]
struct LineOk {
    prev_hash: String,
    entry_hash: String,
    pre_image: PreImage,
    /// A v1/v2 line whose bytes differ from its canonical serialisation:
    /// counted, not refused (it verifies as it always did).
    non_canonical_legacy: bool,
}

/// Verify one decoded line against `raw`, its bytes on disk (without the
/// newline): the pre-image its version names, its hash, its signature
/// (strict, NN-AUD-292), and for v3 that `raw` is its canonical
/// serialisation (external audit EVD-007).
fn verify_frame<T: Frame>(
    mut line: T,
    raw: &[u8],
    kind: &str,
    pk: &VerifyingKey,
) -> std::result::Result<(LineOk, T), LineFault> {
    let pre = pre_image(line.fmt_ver()).map_err(LineFault::Malformed)?;
    let (stored, sig) = {
        let (h, s) = line.seal_mut();
        (std::mem::take(h), std::mem::take(s))
    };
    let digest = chain_digest(&line, kind).map_err(|e| LineFault::Malformed(format!("{e:#}")))?;
    let recomputed = hex::encode(digest);
    if recomputed != stored {
        return Err(LineFault::EntryHash { recomputed, stored });
    }
    let sig_bytes = B64
        .decode(&sig)
        .map_err(|e| LineFault::SigMalformed(format!("agent_sig b64: {e}")))?;
    let sig_arr = <[u8; 64]>::try_from(sig_bytes.as_slice())
        .map_err(|_| LineFault::SigMalformed(format!("agent_sig len {} != 64", sig_bytes.len())))?;
    // External audit NN-AUD-292 (FIMP-013): strict.
    if pk
        .verify_strict(&digest, &Signature::from_bytes(&sig_arr))
        .is_err()
    {
        return Err(LineFault::SigInvalid(LineOk {
            prev_hash: line.prev().to_string(),
            entry_hash: stored,
            pre_image: pre,
            non_canonical_legacy: false,
        }));
    }
    {
        let (h, s) = line.seal_mut();
        *h = stored;
        *s = sig;
    }
    let canonical = serde_json::to_vec(&line).is_ok_and(|b| b == raw);
    if pre == PreImage::V3 && !canonical {
        return Err(LineFault::NonCanonical);
    }
    let ok = LineOk {
        prev_hash: line.prev().to_string(),
        entry_hash: line.seal().0.to_string(),
        pre_image: pre,
        non_canonical_legacy: pre == PreImage::Legacy && !canonical,
    };
    Ok((ok, line))
}

/// A data line or a terminator of an active file or archive.
enum ActiveLine {
    Data,
    Terminator(RotateTerminator),
}

/// Whether a raw line is a terminator: it has a top-level `rotate` key,
/// which no data line may carry ([`RESERVED_LINE_KEYS`]).
fn has_rotate_key(raw: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(raw)
        .ok()
        .is_some_and(|v| v.get("rotate").is_some())
}

/// Decode and verify one raw line of an active file or archive of the log
/// of `P` ([`verify_frame`]).
fn verify_active_line<P: Serialize + DeserializeOwned + ChainPayload>(
    raw: &[u8],
    pk: &VerifyingKey,
) -> std::result::Result<(LineOk, ActiveLine), LineFault> {
    if has_rotate_key(raw) {
        let t: TerminatorLine = serde_json::from_slice(raw)
            .map_err(|e| LineFault::Malformed(format!("terminator decode: {e}")))?;
        let (ok, t) = verify_frame(t, raw, P::KIND, pk)?;
        Ok((ok, ActiveLine::Terminator(t.rotate)))
    } else {
        let d: ChainLine<P> = serde_json::from_slice(raw)
            .map_err(|e| LineFault::Malformed(format!("data decode: {e}")))?;
        let (ok, _) = verify_frame(d, raw, P::KIND, pk)?;
        Ok((ok, ActiveLine::Data))
    }
}

/// Decode and verify one raw manifest line of the log `kind`.
fn verify_manifest_line(
    raw: &[u8],
    kind: &str,
    pk: &VerifyingKey,
) -> std::result::Result<(LineOk, ManifestLine), LineFault> {
    let m: ManifestLine = serde_json::from_slice(raw)
        .map_err(|e| LineFault::Malformed(format!("manifest decode: {e}")))?;
    verify_frame(m, raw, kind, pk)
}

impl LineFault {
    /// The verifier's error for this fault at line `idx` of `file`.
    fn at(self, file: &str, idx: usize) -> LogSetError {
        let file = file.to_string();
        match self {
            LineFault::Malformed(reason) | LineFault::SigMalformed(reason) => {
                LogSetError::Malformed { file, idx, reason }
            }
            LineFault::EntryHash { recomputed, stored } => LogSetError::EntryHashMismatch {
                file,
                idx,
                recomputed,
                stored,
            },
            LineFault::SigInvalid(_) => LogSetError::SignatureInvalid { file, idx },
            LineFault::NonCanonical => LogSetError::NonCanonicalLine { file, idx },
        }
    }

    /// The tail recovery's view of it ([`LineCheck`]).
    fn check(&self) -> LineCheck {
        match self {
            LineFault::SigMalformed(_) | LineFault::SigInvalid(_) => LineCheck::BadSignature,
            LineFault::Malformed(_) | LineFault::EntryHash { .. } | LineFault::NonCanonical => {
                LineCheck::Invalid
            }
        }
    }
}

/// External audit EVD-008 (lab PR 204): once a v3 line has been seen in a
/// set (or a manifest), a later line in the old format is refused — the
/// untagged pre-image is accepted only for what was written before the
/// upgrade.
fn track_format(
    ok: &LineOk,
    seen_v3: &mut bool,
    file: &str,
    idx: usize,
) -> std::result::Result<(), LogSetError> {
    match ok.pre_image {
        PreImage::V3 => {
            *seen_v3 = true;
            Ok(())
        }
        PreImage::Legacy if *seen_v3 => Err(LogSetError::LegacyAfterV3 {
            file: file.to_string(),
            idx,
        }),
        PreImage::Legacy => Ok(()),
    }
}

/// Top-level JSON keys reserved by the line framing. A flattened data
/// payload `P` MUST NOT use any of these: the envelope keys
/// (`fmt_ver`/`prev_hash`/`entry_hash`/`agent_sig`) would corrupt the
/// chain fields, and the control discriminators (`rotate`/`manifest`)
/// would make a data line indistinguishable from a terminator/manifest
/// line. Enforced on every data append by [`check_reserved_keys`] so the
/// discriminator is GUARANTEED at write time, not assumed.
const RESERVED_LINE_KEYS: &[&str] = &[
    "fmt_ver",
    "prev_hash",
    "entry_hash",
    "agent_sig",
    "rotate",
    "manifest",
];

/// Reject a data payload that serialises to a non-object or carries any
/// [`RESERVED_LINE_KEYS`] at the top level. Run on EVERY append (cheap
/// vs the per-append fsync) so an `Option` field that is `None` on the
/// first record but `Some` later cannot slip a reserved key onto disk
/// undetected — the discriminator stays sound for the whole file.
fn check_reserved_keys<P: Serialize>(payload: &P) -> Result<()> {
    let v = serde_json::to_value(payload)
        .map_err(|e| anyhow!("serialising payload for reserved-key check: {e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("chainlog data payload must serialise to a JSON object"))?;
    for k in RESERVED_LINE_KEYS {
        if obj.contains_key(*k) {
            return Err(anyhow!(
                "chainlog payload uses reserved top-level key `{k}` — it would collide \
                 with the line framing / data-vs-control discriminator"
            ));
        }
    }
    Ok(())
}

impl<P: Serialize + ChainPayload> ChainLine<P> {
    /// Build a fully-signed v3 data line chained off `prev_hash`.
    fn sealed<K: ChainSigner>(payload: P, key: &K, prev_hash: &str) -> Result<Self> {
        Self::sealed_as(payload, Some(CHAINLOG_FMT_V3), key, prev_hash)
    }

    /// A data line in the format `fmt_ver` names (the writer: v3; the
    /// tests' legacy fixtures: `None` or v2).
    fn sealed_as<K: ChainSigner>(
        payload: P,
        fmt_ver: Option<u32>,
        key: &K,
        prev_hash: &str,
    ) -> Result<Self> {
        let line = ChainLine {
            payload,
            fmt_ver,
            prev_hash: prev_hash.to_string(),
            entry_hash: String::new(),
            agent_sig: String::new(),
        };
        seal_line(line, key, P::KIND)
    }
}

impl TerminatorLine {
    /// The seal of the log `kind`, in the format `rotate.fmt_ver` names,
    /// stamped by `clock` (lab PR 249).
    fn sealed<K: ChainSigner>(
        rotate: RotateTerminator,
        key: &K,
        prev_hash: &str,
        kind: &str,
        clock: &dyn Clock,
    ) -> Result<Self> {
        let line = TerminatorLine {
            rotate,
            ts: stamp(clock),
            prev_hash: prev_hash.to_string(),
            entry_hash: String::new(),
            agent_sig: String::new(),
        };
        seal_line(line, key, kind)
    }
}

impl ManifestLine {
    /// A manifest row of the log `kind`, in the format `manifest.fmt_ver`
    /// names.
    fn sealed<K: ChainSigner>(
        manifest: ManifestEntry,
        key: &K,
        prev_hash: &str,
        kind: &str,
    ) -> Result<Self> {
        let line = ManifestLine {
            manifest,
            prev_hash: prev_hash.to_string(),
            entry_hash: String::new(),
            agent_sig: String::new(),
        };
        seal_line(line, key, kind)
    }
}

/// Serialise a line struct to a `\n`-terminated JSONL string.
fn to_jsonl<T: Serialize>(line: &T) -> Result<String> {
    let mut s =
        serde_json::to_string(line).map_err(|e| anyhow!("serialising chainlog line: {e}"))?;
    s.push('\n');
    Ok(s)
}

/// Append a pre-serialised line to `path` (create if missing) + fsync.
fn append_and_fsync<H: ChainHost>(path: &Path, line: &str, mode: u32) -> Result<()> {
    let f = append_line::<H>(path, line, mode)?;
    H::sync_all(&f).with_context(|| format!("fsync {}", path.display()))?;
    Ok(())
}

/// Append a pre-serialised line to `path` (create if missing), without
/// waiting for the disk. Returns the open file.
fn append_line<H: ChainHost>(path: &Path, line: &str, mode: u32) -> Result<std::fs::File> {
    let mut f = H::open_with_mode(Open::new().create(true).append(true), mode, path)
        .with_context(|| format!("opening chainlog {} for append", path.display()))?;
    H::append_all(&mut f, line.as_bytes())
        .with_context(|| format!("appending to {}", path.display()))?;
    Ok(f)
}

// ── protection manager (the +i dance hook) ──────────────────────────

/// Hook the rotator calls for the dir-entry mutations (`rename`,
/// `create`, `unlink`) that `chattr +i` on the state dir would block.
///
/// The production impl (in `anti_tamper`) lifts the directory's
/// immutability for the duration of `f`, restoring `+i` on EVERY exit
/// path — success, error, or panic — so a failed rotation can never
/// leave the dir mutable, and registers the new active inode in
/// `PROTECTED_INODES`. Logs outside the protected dir use
/// [`NoProtection`].
///
/// **Object-safe** (no generic methods, `Send + Sync` supertrait) so a
/// single manager can be shared as `Arc<dyn ProtectionManager>` across
/// the several writers under one state dir — `netflow.jsonl` +
/// `fim_drift.jsonl` both live in `/var/lib/northnarrow` and MUST share
/// the same dance mutex (else two concurrent rotations race the dir's
/// `+i`). The writers therefore stay non-generic and unit-testable
/// (tests pass `Arc::new(NoProtection)`).
pub trait ProtectionManager: Send + Sync {
    /// Run `f` with the state dir mutable, then restore immutability
    /// before returning (fail-safe). `f` returns `()`; rotation captures
    /// its outputs (the evicted list) via its own closure environment so
    /// this method stays object-safe.
    fn with_mutable_dir(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()>;

    /// Register a freshly-created active file's inode in
    /// `PROTECTED_INODES` so the LSM defends it like its predecessor.
    fn register_active(&self, path: &Path) -> Result<()>;

    /// Drop an archive's inode from `PROTECTED_INODES` just before it is
    /// evicted (review 80). Left there, the key outlived the file until the
    /// next agent start, and the filesystem gives a freed inode number to
    /// the next file it creates: an unrelated file, anyone's, that could no
    /// longer be written, renamed or removed, each try an anti-tamper
    /// denial (NN-L-AT-001, the strongest posture signal). Default: no
    /// protection, nothing to drop.
    fn release(&self, _path: &Path) -> Result<()> {
        Ok(())
    }
}

/// No-op manager for unprotected logs and tests: the dir is plain-
/// writable, so the dance is a direct call.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoProtection;

impl ProtectionManager for NoProtection {
    fn with_mutable_dir(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        f()
    }
    fn register_active(&self, _path: &Path) -> Result<()> {
        Ok(())
    }
}

// ── rotating writer ─────────────────────────────────────────────────

/// Environment overrides of the evidence logs' active-file caps
/// (test/ops knobs for rotation checks).
pub const FIM_DRIFT_CAP_ENV: &str = "NN_FIM_DRIFT_CAP_BYTES";
pub const DETECTIONS_CAP_ENV: &str = "NN_DETECTIONS_CAP_BYTES";
pub const STATUS_EVENTS_CAP_ENV: &str = "NN_STATUS_EVENTS_CAP_BYTES";
/// R12c (lab PR 270): the `actions` chain's.
pub const ACTIONS_CAP_ENV: &str = "NN_ACTIONS_CAP_BYTES";

/// Lowest cap an environment override may set. External audit MAIN-004:
/// any `u64` used to be taken, so a one-line drop-in could rotate the
/// signed evidence away after every row.
pub const MIN_ENV_CAP_BYTES: u64 = 1024 * 1024;

/// The active-file cap for `env`: `default` unless the variable is set,
/// never below [`MIN_ENV_CAP_BYTES`]. Every override is logged; the
/// self-integrity check also records it in the signed chain.
pub fn cap_from_env(env: &str, default: u64) -> u64 {
    cap_from_value(env, std::env::var(env).ok().as_deref(), default)
}

fn cap_from_value(env: &str, raw: Option<&str>, default: u64) -> u64 {
    let Some(raw) = raw else {
        return default;
    };
    match raw.trim().parse::<u64>() {
        Err(_) => {
            warn!(
                env,
                value = raw,
                default_bytes = default,
                "rotation cap override does not parse — the default applies"
            );
            default
        }
        Ok(bytes) if bytes < MIN_ENV_CAP_BYTES => {
            warn!(
                env,
                requested_bytes = bytes,
                cap_bytes = MIN_ENV_CAP_BYTES,
                "rotation cap override below the floor — raised to the floor"
            );
            MIN_ENV_CAP_BYTES
        }
        Ok(bytes) => {
            if bytes != default {
                warn!(
                    env,
                    cap_bytes = bytes,
                    default_bytes = default,
                    "rotation cap OVERRIDDEN (test/ops knob)"
                );
            }
            bytes
        }
    }
}

/// Mode of the evidence logs the agent creates in its state directory
/// (`/var/lib/northnarrow`: detections, status events, netflow and its
/// listeners, the FIM baseline and drift, the canary chains), their
/// archives and manifests. External audit EVD-019 (NN-AUD-281): they were
/// `0644` and closed only by the directory's `0700`; a copy that keeps
/// the mode (`cp -a`, a backup) or a log moved out of the directory was
/// readable by every local user. Root reads them (`nn-admin`, the agent).
pub const STATE_LOG_FILE_MODE: u32 = 0o600;

/// Size + retention policy for one log.
#[derive(Debug, Clone, Copy)]
pub struct RotationConfig {
    /// Rotate when the active file would exceed this many bytes.
    pub size_cap_bytes: u64,
    /// Keep at most this many sealed archives; evict the oldest beyond.
    /// Total on-disk budget for the log ≈ `(max_archives + 1) *
    /// size_cap_bytes` (+ the small manifest).
    pub max_archives: usize,
    /// Mode for created files.
    pub file_mode: u32,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            size_cap_bytes: 64 * 1024 * 1024,
            max_archives: 8,
            file_mode: STATE_LOG_FILE_MODE,
        }
    }
}

/// A sealed active file waiting for its rename (see `pending_seal`).
#[derive(Debug, Clone)]
struct PendingSeal {
    seq: u64,
    terminator_hash: String,
    bytes: u64,
    records: u64,
}

/// Append-only, rotation-aware, signed chain writer for one log.
pub struct RotatingChainLog<P, K> {
    active_path: PathBuf,
    manifest_path: PathBuf,
    key: K,
    cfg: RotationConfig,
    protection: std::sync::Arc<dyn ProtectionManager>,
    /// Tail `entry_hash` the next data line chains off (the previous
    /// file's terminator hash right after a rotation; GENESIS on a
    /// fresh seq-0 file).
    last_hash: String,
    /// Separate tail for the manifest chain.
    manifest_last_hash: String,
    /// Byte length of the active file. Recovered O(1) from the file length
    /// at open (was an unbounded whole-file walk); the rotation trigger.
    active_bytes: u64,
    /// Records appended *this session* (0 after open — the O(1) open no
    /// longer counts the file). Feeds only the advisory `record_count` in
    /// the terminator/manifest, which the verifier recomputes and does not
    /// trust; NOT used for the rotation decision (that is `active_bytes`).
    active_records: u64,
    /// Seq the NEXT rotation assigns to the sealed file.
    next_seq: u64,
    /// External audit NN-AUD-115: the active file is already sealed (its
    /// terminator is on disk) but the rename did not happen. The next append
    /// retries only the finish step; sealing again would put a second
    /// terminator in one file, which fails `verify_one_file`.
    pending_seal: Option<PendingSeal>,
    /// Lot 298 (external bug hunt, BUG28): the foreign entries the probe
    /// before the seal skipped — set by every `rotate` before it seals,
    /// attested by that rotation's finish step (`ForeignArchive`, with the
    /// entries the rename meets), also when it is retried from
    /// `pending_seal`. Lot 319 (BUG28's partial): a writer opened on a
    /// sealed active file (the open's `complete_interrupted_rotation`) had
    /// none — its probe ran in the process that died; the open sounds the
    /// slots below the sealed one again ([`Self::unattested_foreign_slots`]).
    foreign_before_seal: Vec<(u64, &'static str, u64)>,
    /// Lot 319 (external bug hunt BUG10's partial): why the last eviction
    /// pass stopped (an archive past the budget that cannot be removed), or
    /// `None` when it ran. Told to the host at each change
    /// ([`ChainHost::retention_stalled`]).
    retention_stalled: Option<String>,
    /// External audit NET-019: lines written by [`Self::append_deferred`]
    /// that no fsync has covered yet.
    unsynced: bool,
    /// fsyncs of the active file by this writer (introspection, tests).
    fsyncs: u64,
    /// External audit NN-AUD-109: records appended since the last
    /// [`ManifestEvent::ActiveCheckpoint`], and when it was written.
    since_checkpoint: u64,
    checkpoint_at: std::time::Instant,
    /// Lab PR 249: the time the terminators and manifest rows are stamped
    /// with (the host's unless [`Self::open_with_clock`] was given another).
    clock: std::sync::Arc<dyn Clock>,
    /// Lot 296 (external bug hunt BUG17, BUG27): a write or an fsync of the
    /// active file failed (the error). What it left there is not known —
    /// nothing, the start of a line (a full disk), the whole line (a failed
    /// fsync) —, so the next append reads the tail again first
    /// ([`Self::recover_active`]).
    active_poison: Option<String>,
    /// Lot 353 (the review of #563, F1): the last append failed — told to
    /// the host ([`ChainHost::append_failed`]) until one succeeds.
    append_failing: bool,
    /// Lot 296: the same for the manifest ([`Self::recover_manifest`]).
    manifest_poison: Option<String>,
    /// Lot 296 (lot 295's finding): a rotation the appending thread could
    /// not start — the protection refused to lift the state directory (the
    /// actions chain's response threads may not lift it). Nothing was
    /// sealed: the lines go on in the active file past its cap, and a
    /// thread that may lift it rotates ([`Self::rotate_owed`]).
    rotation_owed: bool,
    _marker: std::marker::PhantomData<P>,
}

/// External audit NN-AUD-109: a checkpoint after this many records...
pub const CHECKPOINT_EVERY_RECORDS: u64 = 1000;
/// ...or after this long with records appended since the last one.
pub const CHECKPOINT_EVERY_SECS: u64 = 600;

impl<P: Serialize + DeserializeOwned + ChainPayload, K: ChainSigner> RotatingChainLog<P, K> {
    /// Open (or initialise) the log at `active_path`. Scans existing
    /// archives to recover `next_seq`, walks the (bounded) active file
    /// for its tail/size/count, and completes a half-finished rotation
    /// if a crash left the active file sealed-but-unrenamed.
    pub fn open(
        active_path: &Path,
        key: K,
        cfg: RotationConfig,
        protection: std::sync::Arc<dyn ProtectionManager>,
    ) -> Result<Self> {
        Self::open_with_clock(
            active_path,
            key,
            cfg,
            protection,
            std::sync::Arc::new(SystemClock),
        )
    }

    /// Lab PR 249: [`Self::open`] stamping the rows it writes — the
    /// terminators and the manifest rows, those written at open included —
    /// with `clock` instead of the host's. Its data lines carry no time of
    /// their own.
    pub fn open_with_clock(
        active_path: &Path,
        key: K,
        cfg: RotationConfig,
        protection: std::sync::Arc<dyn ProtectionManager>,
        clock: std::sync::Arc<dyn Clock>,
    ) -> Result<Self> {
        // Review entry 44: every later open/rename goes through a directory
        // fd taken now, so a mount over the directory cannot divert the log.
        let anchored = K::Host::anchor(active_path);
        let active_path = anchored.as_path();
        let manifest_path = manifest_path_for(active_path);
        let next_seq = scan_max_archive_seq_in::<K::Host>(active_path)?.map_or(1, |m| m + 1);
        // External audit NN-AUD-110: the adopted tail line must recompute
        // to its own `entry_hash` (and is signature-checked) before the
        // chain continues from it or a rotation is completed on its word.
        let pubkey = key.verifying_key();
        let check_active = |l: &[u8]| check_active_line::<P>(l, &pubkey);
        let check_manifest = |l: &[u8]| check_manifest_line(l, P::KIND, &pubkey);
        // Recover the manifest tail O(1). If a prior crash tore its last
        // line, the fragment is replaced by the signed row attesting it (below,
        // once the log can sign one), so the next manifest line can't fuse
        // with it.
        let manifest_rec = recover_tail::<K::Host>(&manifest_path, &check_manifest)?;

        let mut log = Self {
            active_path: active_path.to_path_buf(),
            manifest_path,
            key,
            cfg,
            protection,
            last_hash: GENESIS_PREV_HASH.to_string(),
            manifest_last_hash: manifest_rec.tail_hash.clone(),
            active_bytes: 0,
            active_records: 0,
            next_seq,
            pending_seal: None,
            foreign_before_seal: Vec::new(),
            retention_stalled: None,
            unsynced: false,
            fsyncs: 0,
            since_checkpoint: 0,
            checkpoint_at: std::time::Instant::now(),
            clock,
            active_poison: None,
            append_failing: false,
            manifest_poison: None,
            rotation_owed: false,
            _marker: std::marker::PhantomData,
        };
        // Lot 296: the manifest exists from the open, created inside the `+i`
        // dance by the opening thread (the agent's start, which may lift the
        // state directory's immutability). A writer's thread that may not
        // (the actions chain's response threads) can then still append to it
        // — the attestation of a repair first: without the file that
        // attestation, and with it the repair and every later row, failed
        // (the lab, lot 296). Non-fatal, as the open's checkpoint.
        if let Err(e) = log.ensure_manifest() {
            warn!(
                error = %format!("{e:#}"),
                log = %log.active_path.display(),
                "chainlog: the manifest could not be created at open"
            );
        }

        // Attest a manifest self-repair into its own meta-chain (chained off
        // the recovered tail) — truncating a signed log MUST be recorded. Lot
        // 296 (external bug hunt BUG39): the row takes the fragment's place,
        // so the manifest is never cut without it.
        if manifest_rec.torn {
            log.replace_torn_manifest_tail(&manifest_rec)?;
        }
        if let Some(reason) = &manifest_rec.unverified {
            log.attest_tail_unverified("manifest", &manifest_rec.tail_hash, reason);
        }

        // Recover the active file's tail O(1) — replaces the unbounded
        // whole-file walk that was the BUG-026 boot hang. Repair + attest a
        // torn tail the same way (the agent is exempt from its own LSM
        // setattr deny, so the in-place truncate is allowed).
        let active_rec = recover_tail::<K::Host>(active_path, &check_active)?;
        if active_rec.torn {
            // Lot 296 (external bug hunt BUG39): attested first, then cut. A
            // cut made first and then not attested (the manifest could not be
            // written once) was attested by no later open: it found no torn
            // tail. A failed attestation now leaves the fragment in place, and
            // the next open repairs and attests it. The manifest is created
            // first if need be, inside the `+i` dance (a new name).
            log.ensure_manifest()?;
            log.attest_torn_repair(
                "active",
                active_rec.clean_len,
                active_rec.dropped_bytes,
                active_rec.dropped_sha256.clone(),
            )?;
            truncate_file::<K::Host>(active_path, active_rec.clean_len)?;
        }
        if let Some(reason) = &active_rec.unverified {
            log.attest_tail_unverified("active", &active_rec.tail_hash, reason);
        }
        if let Some(this_seq) = active_rec.sealed_seq {
            // Crash recovery: the active file was sealed (terminator
            // written) but the rename never completed. Finish it so the
            // invariant "the active file has no terminator" is restored.
            // External audit NN-AUD-110: only a fully decoded, verified
            // terminator gets here, and its own `this_seq` names the slot.
            log.last_hash = active_rec.tail_hash; // terminator hash → meta-chain link
            log.active_bytes = active_rec.clean_len;
            if let Err(e) = log.complete_interrupted_rotation(this_seq) {
                // External audit NN-AUD-115: keep the log usable; the next
                // append retries the finish step (never a second seal).
                error!(
                    error = %format!("{e:#}"),
                    log = %log.active_path.display(),
                    "chainlog: could not finish an interrupted rotation at open; will retry"
                );
            }
        } else {
            log.last_hash = if active_rec.clean_len == 0 {
                // Fresh seq-0 file roots at GENESIS; a fresh post-rotation
                // file would already have its first line written, so an
                // empty active here is genuinely seq-0.
                if next_seq == 1 {
                    GENESIS_PREV_HASH.to_string()
                } else {
                    // Empty active after rotation: its first line must
                    // chain off the prior archive's terminator.
                    log.prior_link_or_genesis(next_seq - 1)
                }
            } else {
                active_rec.tail_hash
            };
            log.active_bytes = active_rec.clean_len;
            // Lot 319 (the mini-hunt of BUG28's partial): a foreign entry
            // planted at an archive name while the log was closed sits below
            // the next seq the open takes (past every name on disk): no
            // rotation probes it. It is attested here, once.
            log.attest_foreign_slots_at_open();
        }
        // `active_records` is intentionally left 0 here: the O(1) open no
        // longer counts the file (that was the unbounded walk). It now
        // tracks records appended *this session* and feeds only the
        // terminator/manifest `record_count`, which the verifier treats as
        // advisory (it recounts independently — see `verify_one_file`). The
        // rotation trigger keys on `active_bytes` (recovered from the file
        // length), not on this count.
        //
        // External audit NN-AUD-109: anchor what this open found, unless the
        // manifest already says exactly that. Non-fatal.
        if log.pending_seal.is_none() && log.active_bytes > 0 {
            let current = (log.next_seq, log.active_bytes, log.last_hash.clone());
            let anchored = manifest_tail_events::<K::Host>(&log.active_path, P::KIND, &pubkey)
                .into_iter()
                .find_map(|e| match e {
                    ManifestEvent::ActiveCheckpoint {
                        seq,
                        bytes,
                        tail_hash,
                    } => Some((seq, bytes, tail_hash)),
                    _ => None,
                });
            if anchored.as_ref() != Some(&current) {
                if let Err(e) = log.checkpoint() {
                    warn!(
                        error = %format!("{e:#}"),
                        log = %log.active_path.display(),
                        "chainlog: active checkpoint not written at open"
                    );
                }
            }
        }
        Ok(log)
    }

    /// Tail hash the next data line will chain off (test/introspection).
    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }

    /// The verifying key of this log's signing key (the read path checks
    /// rows with it, external audit NN-AUD-112).
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// External audit NN-AUD-109: record the active file's head in the
    /// manifest ([`ManifestEvent::ActiveCheckpoint`]). Nothing to record
    /// for an empty active file.
    pub fn checkpoint(&mut self) -> Result<()> {
        if self.active_bytes == 0 || self.pending_seal.is_some() {
            return Ok(());
        }
        // NET-019 group commit: the head recorded must be on disk first, or
        // a power loss would leave a checkpoint naming a line that is gone
        // (read at the next boot as a truncation).
        self.sync()?;
        self.ensure_manifest()?;
        self.manifest_append(ManifestEvent::ActiveCheckpoint {
            seq: self.next_seq,
            bytes: self.active_bytes,
            tail_hash: self.last_hash.clone(),
        })?;
        self.since_checkpoint = 0;
        self.checkpoint_at = std::time::Instant::now();
        Ok(())
    }

    /// Create the manifest if it does not exist yet, inside the `+i`
    /// dance (a new name in the immutable state directory), and register
    /// it. Must not be called from inside the dance (it takes it).
    fn ensure_manifest(&mut self) -> Result<()> {
        if K::Host::symlink_metadata(&self.manifest_path).is_ok() {
            return Ok(());
        }
        let manifest = self.manifest_path.clone();
        let mode = self.cfg.file_mode;
        let create = || match K::Host::open_with_mode(
            Open::new().create_new(true).write(true),
            mode,
            &manifest,
        ) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        };
        // Lot 296: a plain create first, the protection's lift only when the
        // directory refuses a new name (its `+i`, EPERM). The lift is the
        // state directory's whatever directory the log is in: the open makes
        // the manifest now, and a test agent's logs, elsewhere, lifted the
        // installed agent's state directory at every start (its denials
        // raised that agent's posture to COMBAT in the CI's privileged run).
        match create() {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                self.protection.with_mutable_dir(&mut || {
                    create()
                        .map_err(|e| anyhow!(e).context(format!("creating {}", manifest.display())))
                })?;
            }
            Err(e) => return Err(anyhow!(e).context(format!("creating {}", manifest.display()))),
        }
        if let Err(e) = self.protection.register_active(&self.manifest_path) {
            warn!(
                error = %format!("{e:#}"),
                path = %self.manifest_path.display(),
                "chainlog: could not register the manifest in PROTECTED_INODES"
            );
        }
        Ok(())
    }

    /// A checkpoint is due after an append.
    fn checkpoint_due(&self) -> bool {
        self.since_checkpoint >= CHECKPOINT_EVERY_RECORDS
            || (self.since_checkpoint > 0
                && self.checkpoint_at.elapsed().as_secs() >= CHECKPOINT_EVERY_SECS)
    }

    /// Count one appended record and write a checkpoint when due
    /// (non-fatal: the record is already on disk).
    fn after_append(&mut self) {
        self.since_checkpoint += 1;
        if self.checkpoint_due() {
            if let Err(e) = self.checkpoint() {
                warn!(
                    error = %format!("{e:#}"),
                    log = %self.active_path.display(),
                    "chainlog: active checkpoint not written"
                );
                self.checkpoint_at = std::time::Instant::now();
            }
        }
    }

    /// Append one payload as a signed data line, rotating first if it
    /// would push the active file past the size cap. Returns the new
    /// line's `entry_hash`. The line is on disk (fsync) when this returns.
    pub fn append(&mut self, payload: P) -> Result<String> {
        self.append_with(payload, true)
    }

    /// External audit NET-019: [`Self::append`] without the fsync, for a
    /// group commit. The line is written (other readers see it); it is on
    /// disk at the next [`Self::sync`] or rotation. Until then a crash of
    /// the host can lose it, or tear it — the next open cuts a torn tail
    /// and attests the repair (`repair_torn_tail`), so the chain stays
    /// verifiable. The caller bounds how long lines wait.
    pub fn append_deferred(&mut self, payload: P) -> Result<String> {
        self.append_with(payload, false)
    }

    /// External audit NET-019: fsync the lines [`Self::append_deferred`]
    /// wrote. A no-op when there are none.
    pub fn sync(&mut self) -> Result<()> {
        if !self.unsynced {
            return Ok(());
        }
        let synced = K::Host::open(Open::new().append(true), &self.active_path)
            .with_context(|| format!("opening chainlog {} for fsync", self.active_path.display()))
            .and_then(|f| {
                K::Host::sync_all(&f)
                    .with_context(|| format!("fsync {}", self.active_path.display()))
            });
        if let Err(e) = synced {
            // Lot 296: read again before the next line, like any failed write
            self.active_poison = Some(format!("{e:#}"));
            return Err(e);
        }
        self.unsynced = false;
        self.fsyncs += 1;
        Ok(())
    }

    /// The archives this chain keeps (R12c-2: an archive within them that
    /// is missing was removed, not evicted).
    pub fn max_archives(&self) -> usize {
        self.cfg.max_archives
    }

    /// The active file (R12c, lab PR 270: a caller's own fsync of it,
    /// [`sync_detached`]).
    pub fn active_path(&self) -> &Path {
        &self.active_path
    }

    /// R12c-2 (lab PR 270; review of #476): where the chain's head is — the
    /// number the active file will have as an archive, and the bytes in it.
    /// Together they only grow while the chain is appended to (a rotation
    /// raises the first and starts the second again), across a reopen too:
    /// a tail cut from the active file, or a rotation undone, goes back.
    pub fn position(&self) -> (u64, u64) {
        (self.next_seq, self.active_bytes)
    }

    /// R12c (lab PR 270): the fsync of the lines [`Self::append_deferred`]
    /// wrote, left to the caller, who does it with [`sync_detached`] once it
    /// no longer holds whatever guards this writer (other writers of the
    /// chain do not wait behind a slow disk's fsync). The lines count as
    /// synced from here; `None` when none wait. A rotation in between
    /// synced them already (its terminator's fsync).
    pub fn detach_sync(&mut self) -> Option<PathBuf> {
        if !self.unsynced {
            return None;
        }
        self.unsynced = false;
        self.fsyncs += 1;
        Some(self.active_path.clone())
    }

    /// Whether lines written by [`Self::append_deferred`] wait for an fsync.
    pub fn has_unsynced(&self) -> bool {
        self.unsynced
    }

    /// fsyncs of the active file by this writer since it was opened.
    pub fn fsyncs(&self) -> u64 {
        self.fsyncs
    }

    /// Write `bytes` to the active file, with or without an fsync. Lot 296:
    /// a failure poisons the writer — the next append reads the tail again.
    fn write_active(&mut self, bytes: &str, durable: bool) -> Result<()> {
        let written = if durable {
            append_and_fsync::<K::Host>(&self.active_path, bytes, self.cfg.file_mode)
        } else {
            append_line::<K::Host>(&self.active_path, bytes, self.cfg.file_mode).map(drop)
        };
        if let Err(e) = written {
            self.active_poison = Some(format!("{e:#}"));
            return Err(e);
        }
        if durable {
            // The fsync covers the earlier deferred lines of this file.
            self.unsynced = false;
            self.fsyncs += 1;
        } else {
            self.unsynced = true;
        }
        Ok(())
    }

    /// Lot 296 (external bug hunt BUG17, BUG27): after a failed write or
    /// fsync of the active file, its tail is read again as the open reads it,
    /// before the next line:
    ///
    /// - what the failure left after the last complete line — the start of a
    ///   line, a full disk — is cut, attested in the manifest first (as at
    ///   the open, BUG39): the next line no longer fuses with it into a line
    ///   that breaks the chain for good;
    /// - a line it wrote whole (its fsync failed) is the chain's tail: the
    ///   next line chains off it, not off the one before (a fork), and the
    ///   position the checkpoints name is the file's;
    /// - a seal written whole (its fsync failed) finishes its rotation: the
    ///   file is never sealed a second time.
    ///
    /// A failure here keeps the writer poisoned: the next append tries again.
    fn recover_active(&mut self) -> Result<()> {
        let Some(cause) = self.active_poison.take() else {
            return Ok(());
        };
        let r = self.reread_active(&cause);
        if r.is_err() && self.active_poison.is_none() {
            self.active_poison = Some(cause);
        }
        r
    }

    fn reread_active(&mut self, cause: &str) -> Result<()> {
        let pubkey = self.key.verifying_key();
        let rec =
            recover_tail::<K::Host>(&self.active_path, &|l| check_active_line::<P>(l, &pubkey))
                .context("reading the active file's tail again after a failed write")?;
        if rec.torn {
            self.ensure_manifest()?;
            self.attest_torn_repair(
                "active",
                rec.clean_len,
                rec.dropped_bytes,
                rec.dropped_sha256.clone(),
            )?;
            truncate_file::<K::Host>(&self.active_path, rec.clean_len)?;
        }
        let before = self.active_bytes;
        if let Some(seq) = rec.sealed_seq {
            // the seal is on file: the next append finishes that rotation
            self.last_hash = rec.tail_hash.clone();
            self.active_bytes = rec.clean_len;
            self.pending_seal = Some(PendingSeal {
                seq,
                terminator_hash: rec.tail_hash,
                bytes: before,
                records: self.active_records,
            });
        } else if rec.clean_len == 0 {
            if before > 0 {
                // emptied under the writer: rooted as the open roots it
                self.last_hash = if self.next_seq == 1 {
                    GENESIS_PREV_HASH.to_string()
                } else {
                    self.prior_link_or_genesis(self.next_seq - 1)
                };
            }
            self.active_bytes = 0;
        } else {
            if rec.clean_len > before {
                self.active_records += 1;
            }
            self.last_hash = rec.tail_hash;
            self.active_bytes = rec.clean_len;
        }
        if self.active_bytes < before {
            error!(
                log = %self.active_path.display(),
                left = before,
                now = self.active_bytes,
                "chainlog: the active file is shorter than this writer left it"
            );
        }
        warn!(
            log = %self.active_path.display(),
            error = %cause,
            cut = rec.torn.then_some(rec.dropped_bytes),
            kept = self.active_bytes.saturating_sub(before),
            sealed = self.pending_seal.is_some(),
            "chainlog: tail read again after a failed write"
        );
        if self.active_bytes > before {
            // the line kept: its fsync failed, so another one now
            self.unsynced = true;
            self.sync()?;
        }
        Ok(())
    }

    fn append_with(&mut self, payload: P, durable: bool) -> Result<String> {
        // a payload the chain refuses is the caller's error, not the log's
        check_reserved_keys(&payload)?;
        let r = self.append_with_inner(payload, durable);
        // Lot 353 (the review of #563, F1): a signed chain that stops taking
        // rows is told to the host at each change — never silent.
        match &r {
            Err(e) => {
                self.append_failing = true;
                K::Host::append_failed(&self.active_path, Some(&format!("{e:#}")));
            }
            Ok(_) if self.append_failing => {
                self.append_failing = false;
                K::Host::append_failed(&self.active_path, None);
            }
            Ok(_) => {}
        }
        r
    }

    fn append_with_inner(&mut self, payload: P, durable: bool) -> Result<String> {
        self.recover_active()?;
        // External audit NN-AUD-115: a previous rotation sealed the active
        // file but could not rename it. Retry only the finish step.
        // (a sealed file takes no line: until then the rotation is owed —
        // `rotation_owed` — to a thread that may finish it)
        if let Some(p) = self.pending_seal.clone() {
            self.finish_rotation(p.seq, p.terminator_hash, p.bytes, p.records)?;
        }
        let line = ChainLine::sealed(payload, &self.key, &self.last_hash)?;
        let bytes = to_jsonl(&line)?;
        // Guard on `active_bytes` (recovered from the file length at open),
        // NOT `active_records` (which is now 0 after a mid-life open): a
        // pre-existing over-cap active file — e.g. a legacy log inherited at
        // the BUG-026 migration — must rotate on its FIRST append, and an
        // empty fresh file (0 bytes) must NOT rotate its first line.
        if self.active_bytes > 0
            && self.active_bytes + bytes.len() as u64 > self.cfg.size_cap_bytes
            && self.may_rotate_here()
        {
            self.rotate()?;
            // After rotation the line was hashed off the OLD tail; rebuild
            // it off the new tail (the terminator hash / meta-chain link).
            let line = ChainLine::sealed(line.payload, &self.key, &self.last_hash)?;
            let bytes = to_jsonl(&line)?;
            self.write_active(&bytes, durable)?;
            self.last_hash = line.entry_hash.clone();
            self.active_bytes += bytes.len() as u64;
            self.active_records += 1;
            self.after_append();
            return Ok(line.entry_hash);
        }
        self.write_active(&bytes, durable)?;
        self.last_hash = line.entry_hash.clone();
        self.active_bytes += bytes.len() as u64;
        self.active_records += 1;
        self.after_append();
        Ok(line.entry_hash)
    }

    /// Lot 296 (lot 295's finding): whether this thread may rotate — the
    /// protection lifts the directory (and puts it back) with nothing done
    /// in between, before anything is sealed. A thread it refuses (the
    /// actions chain's response threads: no `CAP_LINUX_IMMUTABLE`) used to
    /// seal the file, fail the rename, and lose every later line of the
    /// chain (a sealed file takes none). Refused, the line goes on past the
    /// cap and the rotation is owed ([`Self::rotate_owed`]); said once.
    fn may_rotate_here(&mut self) -> bool {
        match self.protection.with_mutable_dir(&mut || Ok(())) {
            Ok(()) => true,
            Err(e) => {
                if !self.rotation_owed {
                    warn!(
                        error = %format!("{e:#}"),
                        log = %self.active_path.display(),
                        cap = self.cfg.size_cap_bytes,
                        "chainlog: this thread may not rotate the log; its lines go on past the \
                         cap until a thread that may rotates it"
                    );
                }
                self.rotation_owed = true;
                false
            }
        }
    }

    /// Lot 296: a rotation this writer owes ([`Self::may_rotate_here`]
    /// refused it, or a seal waits for its rename).
    pub fn rotation_owed(&self) -> bool {
        self.rotation_owed || self.pending_seal.is_some()
    }

    /// Lot 319 (BUG10's partial): why the retention stalled at the last
    /// rotation (an archive past the budget that cannot be removed: every
    /// pass stops there and the disk use grows), `None` when the last pass
    /// ran — or no rotation ran since the open.
    pub fn retention_stalled(&self) -> Option<&str> {
        self.retention_stalled.as_deref()
    }

    /// Lot 296: the owed rotation, done on the calling thread — one the
    /// protection lets lift the directory (the actions chain's rotation
    /// thread). `Ok(true)`: the active file was archived.
    pub fn rotate_owed(&mut self) -> Result<bool> {
        if !self.rotation_owed() {
            return Ok(false);
        }
        self.recover_active()?;
        if let Some(p) = self.pending_seal.clone() {
            self.finish_rotation(p.seq, p.terminator_hash, p.bytes, p.records)?;
            return Ok(true);
        }
        if self.active_bytes == 0 {
            self.rotation_owed = false;
            return Ok(false);
        }
        if !self.may_rotate_here() {
            // nothing sealed: still owed
            return Err(anyhow!(
                "{}: this thread may not rotate the log either",
                self.active_path.display()
            ));
        }
        self.rotate()?;
        Ok(true)
    }

    /// Seal the active file, archive it, open a fresh active, and evict
    /// the oldest archive(s) beyond the retention budget.
    fn rotate(&mut self) -> Result<()> {
        // External audit NN-AUD-115: the archive slot is free in every state
        // this writer produces, so an occupied slot is a foreign entry. Pick
        // the next free slot before sealing, so the terminator names the
        // archive it will really become (lstat: a symlink counts as taken).
        // Lot 298 (BUG28): each slot skipped is attested like one met at the
        // rename (`ForeignArchive` and an ERROR); it went unsaid. Lot 319
        // (the mini-hunt): and each one jumped over — the next candidate is
        // past every archive name on disk, so a foreign name between the
        // first slot probed and the one sealed went unsaid too.
        let start = self.next_seq;
        let mut seq = start;
        for _ in 0..MAX_SLOT_PROBES {
            if slot_kind::<K::Host>(&archive_path(&self.active_path, seq)).is_none() {
                break;
            }
            seq = next_free_candidate::<K::Host>(&self.active_path, seq);
        }
        self.next_seq = seq;
        self.foreign_before_seal = self.taken_slots(start, seq);
        let term = TerminatorLine::sealed(
            RotateTerminator {
                fmt_ver: CHAINLOG_FMT_V3,
                this_seq: seq,
                next_seq: seq + 1,
                record_count: self.active_records,
                bytes: self.active_bytes,
            },
            &self.key,
            &self.last_hash,
            P::KIND,
            self.clock.as_ref(),
        )?;
        let terminator_hash = term.entry_hash.clone();
        let sealed_bytes = self.active_bytes;
        let sealed_records = self.active_records;
        // SEAL: append the terminator to the active file. Done OUTSIDE the
        // `+i` dance — appending to an *existing* file is allowed under an
        // immutable dir; only NEW/renamed dir entries need the lift.
        if let Err(e) =
            append_and_fsync::<K::Host>(&self.active_path, &to_jsonl(&term)?, self.cfg.file_mode)
        {
            // Lot 296 (BUG27): a seal on file whose fsync failed finishes its
            // rotation at the next append (`recover_active`), never sealed twice
            self.active_poison = Some(format!("{e:#}"));
            return Err(e);
        }
        // The terminator's fsync covers the deferred lines before it.
        self.unsynced = false;
        self.fsyncs += 1;
        self.pending_seal = Some(PendingSeal {
            seq,
            terminator_hash: terminator_hash.clone(),
            bytes: sealed_bytes,
            records: sealed_records,
        });
        self.finish_rotation(seq, terminator_hash, sealed_bytes, sealed_records)
    }

    /// Commit a sealed active file to its `seq` archive and open a fresh
    /// active. Shared by [`rotate`] (which writes the terminator first) and
    /// [`complete_interrupted_rotation`] (whose active was sealed before a
    /// crash). BUG-030 — failure-atomic, and EVERY dir-entry mutation runs
    /// INSIDE the `+i` dance:
    ///
    /// 1. **rename** active → `.NNNNNN`, never over an existing name (an
    ///    occupied slot is foreign: skipped and attested, NN-AUD-115).
    /// 2. **advance** `next_seq` + reset counters IMMEDIATELY — the archive
    ///    is now committed on disk, so NO later failure in this function can
    ///    re-rotate into `seq` and overwrite the sealed archive (the bug-2
    ///    data-loss path).
    /// 3. **create** the fresh empty active + register its inode.
    /// 4. **manifest** Rotated/Evicted rows — created INSIDE the dance (a new
    ///    `.manifest.jsonl` dir entry the `+i` dir would otherwise reject with
    ///    EPERM: the bug-1 path). NON-FATAL: a missing manifest row is
    ///    recoverable (the verifier doesn't need it for a non-evicted set); a
    ///    destroyed signed archive is not. Priority: never lose signed data >
    ///    attest the rotation.
    fn finish_rotation(
        &mut self,
        seq: u64,
        terminator_hash: String,
        sealed_bytes: u64,
        sealed_records: u64,
    ) -> Result<()> {
        let active = self.active_path.clone();
        let file_mode = self.cfg.file_mode;
        let max_archives = self.cfg.max_archives;
        // Receiver clone + a second clone for register_active, so the dance
        // closure can borrow `self` mutably (advance + manifest) without
        // aliasing the protection manager it runs under.
        let protection = std::sync::Arc::clone(&self.protection);
        let protection_inner = std::sync::Arc::clone(&self.protection);
        protection.with_mutable_dir(&mut || -> Result<()> {
            // 1. RENAME without replacing anything. External audit NN-AUD-115:
            //    this used to skip the rename when the archive name existed
            //    and then truncate the active anyway, destroying the sealed
            //    file. The slot is free in every state this writer produces,
            //    so an occupied one is foreign: leave it untouched, attest it
            //    below and archive into the next free slot.
            let mut seq = seq;
            let mut foreign: Vec<(u64, &'static str, u64)> = self.foreign_before_seal.clone();
            let mut attempts = 0;
            loop {
                let archive = archive_path(&active, seq);
                match K::Host::rename_noreplace(&active, &archive) {
                    Ok(()) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let (kind, bytes) = slot_kind::<K::Host>(&archive).unwrap_or(("other", 0));
                        foreign.push((seq, kind, bytes));
                        attempts += 1;
                        if attempts >= MAX_SLOT_PROBES {
                            return Err(anyhow!(
                                "sealing {}: {attempts} archive slots taken by foreign entries",
                                active.display()
                            ));
                        }
                        seq = next_free_candidate::<K::Host>(&active, seq);
                    }
                    Err(e) => {
                        return Err(anyhow!(e).context(format!(
                            "sealing {} → {}",
                            active.display(),
                            archive.display()
                        )))
                    }
                }
            }
            // 2. COMMIT POINT — advance seq + reset counters immediately. The
            //    archive is now on disk; from here no failure may re-rotate
            //    into `seq`. last_hash = terminator (fresh active's chain link).
            self.last_hash = terminator_hash.clone();
            self.active_bytes = 0;
            self.active_records = 0;
            self.next_seq = seq + 1;
            self.pending_seal = None;
            self.rotation_owed = false;
            // The `Rotated` row anchors the sealed file.
            self.since_checkpoint = 0;
            self.checkpoint_at = std::time::Instant::now();
            // 3. Fresh empty active (O_EXCL: never truncate or follow a name
            //    that appeared after the rename) + register its inode.
            create_fresh_active::<K::Host>(&active, file_mode)?;
            protection_inner.register_active(&active)?;
            // 4. Manifest + eviction — NON-FATAL (archive already committed).
            //    Lot 296 (external bug hunt BUG10): the archives a failed pass
            //    removed before its failure keep their `Evicted` rows.
            let (evicted, failed) =
                evict_excess_archives::<K::Host>(&active, max_archives, protection_inner.as_ref());
            // Lot 319 (BUG10's partial): a pass that stopped is a stalled
            // retention — said to the host, not an ERROR alone.
            let stalled = failed.map(|(at, e)| {
                error!(
                    error = %format!("{e:#}"),
                    evicted = evicted.len(),
                    "chainlog: archive eviction failed post-rotate (committed; continuing)"
                );
                stall_reason(at, &e)
            });
            self.note_retention(stalled);
            let rotated = self.manifest_append(ManifestEvent::Rotated {
                seq,
                terminator_hash: terminator_hash.clone(),
                bytes: sealed_bytes,
                records: sealed_records,
            });
            // Review 81: the manifest is born at the first rotation; protect
            // it like the logs it attests (idempotent on later rotations).
            if K::Host::exists(&self.manifest_path) {
                if let Err(e) = protection_inner.register_active(&self.manifest_path) {
                    warn!(
                        error = %format!("{e:#}"),
                        path = %self.manifest_path.display(),
                        "chainlog: could not register the manifest in PROTECTED_INODES"
                    );
                }
            }
            if let Err(e) = rotated {
                error!(
                    error = %e, seq,
                    "chainlog: manifest Rotated append failed — archive committed + chain \
                     intact; manifest row missing but recoverable (BUG-030 degrade)"
                );
            }
            for (fseq, kind, bytes) in foreign.drain(..) {
                error!(
                    seq = fseq, kind, bytes,
                    log = %active.display(),
                    "chainlog: a foreign entry holds an archive slot; archived to the next free slot"
                );
                if let Err(e) = self.manifest_append(ManifestEvent::ForeignArchive {
                    seq: fseq,
                    entry_type: kind.to_string(),
                    bytes,
                }) {
                    error!(error = %e, fseq, "chainlog: manifest ForeignArchive append failed (continuing)");
                }
            }
            for (eseq, ehash, age) in evicted {
                if let Err(e) = self.manifest_append(ManifestEvent::Evicted {
                    seq: eseq,
                    terminator_hash: ehash,
                }) {
                    error!(error = %e, eseq, "chainlog: manifest Evicted append failed (continuing)");
                }
                // lot 370 (02-3.1): an archive the retention dropped young
                K::Host::archive_evicted(&active, eseq, age);
            }
            Ok(())
        })
    }

    /// Finish a rotation that crashed after the seal but before/at the
    /// rename. The active file currently ends in a verified terminator for
    /// `seq` (its `this_seq`); [`finish_rotation`] renames it to its archive
    /// (never over an existing name) and opens a fresh active. `self.last_hash` is already the terminator
    /// hash (set by `open` from the recovered tail), so it is the meta-chain
    /// link for the fresh active's first line.
    ///
    /// Lot 319 (external bug hunt BUG28's partial): the probe that chose
    /// `seq` ran in the process that died, and the foreign slots it skipped
    /// died with it: they are sounded again here, from the last rotation the
    /// manifest records ([`Self::unattested_foreign_slots`]), and attested
    /// by the finish step.
    fn complete_interrupted_rotation(&mut self, seq: u64) -> Result<()> {
        let terminator_hash = self.last_hash.clone();
        let sealed_bytes = self.active_bytes;
        let sealed_records = self.active_records;
        self.foreign_before_seal = self.unattested_foreign_slots(seq);
        self.pending_seal = Some(PendingSeal {
            seq,
            terminator_hash: terminator_hash.clone(),
            bytes: sealed_bytes,
            records: sealed_records,
        });
        self.finish_rotation(seq, terminator_hash, sealed_bytes, sealed_records)
    }

    /// Lot 319 (BUG28's partial): the foreign entries at the archive names
    /// below `seq` that no `ForeignArchive` row names — from the slot after
    /// the newest `Rotated` row in the manifest's tail (this log's own
    /// archives are below it), from the first slot without one. The
    /// manifest is read only when a name below `seq` is not one of this
    /// log's archives (an open's common case reads archives' last lines
    /// alone).
    ///
    /// The review of #544 (F1): a terminator signed with another key counts
    /// as the log's own only when the manifest holds no `Rotated` row this
    /// key verifies — the case of a regenerated key, whose archives all
    /// predate it. With such a row, a slot above it holds nothing this log
    /// sealed under another key, and a forged terminator there (its hash
    /// recomputes: the pre-image is public) is a foreign entry.
    fn unattested_foreign_slots(&self, seq: u64) -> Vec<(u64, &'static str, u64)> {
        let found = self.foreign_names(0, seq, false);
        if found.is_empty() {
            return found;
        }
        let pk = self.key.verifying_key();
        let tail = manifest_tail_events::<K::Host>(&self.active_path, P::KIND, &pk);
        let rotated = tail.iter().find_map(|e| match e {
            ManifestEvent::Rotated { seq: r, .. } if *r < seq => Some(r + 1),
            _ => None,
        });
        let found = match rotated {
            Some(_) => found,
            // no rotation this key verifies: an earlier key's archives
            None => found
                .into_iter()
                .filter(|(s, kind, _)| *kind != "file" || !self.is_own_archive(*s, true))
                .collect(),
        };
        let from = rotated.unwrap_or(0);
        let attested: BTreeSet<u64> = tail
            .iter()
            .filter_map(|e| match e {
                ManifestEvent::ForeignArchive { seq, .. } => Some(*seq),
                _ => None,
            })
            .collect();
        self.capped(
            found
                .into_iter()
                .filter(|(s, _, _)| *s >= from && !attested.contains(s))
                .collect(),
        )
    }

    /// Lot 319 (the mini-hunt of BUG28's partial): the foreign entries at
    /// the archive names below the next seq that no `ForeignArchive` row
    /// names, each attested (`ForeignArchive` and an ERROR). Non-fatal.
    fn attest_foreign_slots_at_open(&mut self) {
        for (seq, kind, bytes) in self.unattested_foreign_slots(self.next_seq) {
            error!(
                seq, kind, bytes,
                log = %self.active_path.display(),
                "chainlog: a foreign entry holds an archive name (found at the open)"
            );
            if let Err(e) = self.manifest_append(ManifestEvent::ForeignArchive {
                seq,
                entry_type: kind.to_string(),
                bytes,
            }) {
                error!(error = %format!("{e:#}"), seq, "chainlog: manifest ForeignArchive append failed");
            }
        }
    }

    /// Lot 319 (BUG28; the review of #544, F1): every entry at the archive
    /// names `from..to` — the rotation's probe range, above every archive
    /// this writer sealed: each name there is foreign, as on `main` (no
    /// terminator read: a forged one would pass): `(seq, kind, lstat
    /// size)`, at most [`MAX_FOREIGN_ATTESTED`].
    fn taken_slots(&self, from: u64, to: u64) -> Vec<(u64, &'static str, u64)> {
        let seqs = list_archive_seqs_in::<K::Host>(&self.active_path).unwrap_or_default();
        self.capped(
            seqs.into_iter()
                .filter(|s| (from..to).contains(s))
                .filter_map(|seq| {
                    let (kind, bytes) =
                        slot_kind::<K::Host>(&archive_path(&self.active_path, seq))?;
                    Some((seq, kind, bytes))
                })
                .collect(),
        )
    }

    /// The entries at the archive names `from..to` that are not this log's
    /// archives ([`Self::is_own_archive`]; `earlier_key`: an earlier key's
    /// terminator counts too), without the bound.
    fn foreign_names(
        &self,
        from: u64,
        to: u64,
        earlier_key: bool,
    ) -> Vec<(u64, &'static str, u64)> {
        let seqs = list_archive_seqs_in::<K::Host>(&self.active_path).unwrap_or_default();
        seqs.into_iter()
            .filter(|s| (from..to).contains(s))
            .filter_map(|seq| {
                let (kind, bytes) = slot_kind::<K::Host>(&archive_path(&self.active_path, seq))?;
                (kind != "file" || !self.is_own_archive(seq, earlier_key))
                    .then_some((seq, kind, bytes))
            })
            .collect()
    }

    /// At most [`MAX_FOREIGN_ATTESTED`] of `found` (an ERROR says how many
    /// more).
    fn capped(&self, mut found: Vec<(u64, &'static str, u64)>) -> Vec<(u64, &'static str, u64)> {
        if found.len() > MAX_FOREIGN_ATTESTED {
            error!(
                log = %self.active_path.display(),
                more = found.len() - MAX_FOREIGN_ATTESTED,
                "chainlog: more foreign entries at archive names than one pass attests"
            );
            found.truncate(MAX_FOREIGN_ATTESTED);
        }
        found
    }

    /// Lot 319 (BUG28): whether archive `seq` is this log's — its last line
    /// (within [`OWN_TERMINATOR_WINDOW`]) is a terminator of this log naming
    /// `seq`, verified with this writer's key, or — `earlier_key` — with its
    /// hash recomputing under another key (an archive sealed before the key
    /// was regenerated). A sealed archive whose `Rotated` row the manifest
    /// lacks (the row failed, BUG-030's degrade) is one.
    fn is_own_archive(&self, seq: u64, earlier_key: bool) -> bool {
        let path = archive_path(&self.active_path, seq);
        let Ok(mut f) = K::Host::open_read_nofollow(&path) else {
            return false;
        };
        let Ok(len) = f.metadata().map(|m| m.len()) else {
            return false;
        };
        let window = len.min(OWN_TERMINATOR_WINDOW);
        let mut buf = Vec::new();
        if f.seek(SeekFrom::Start(len - window)).is_err()
            || f.take(window).read_to_end(&mut buf).is_err()
        {
            return false;
        }
        let Some(body) = buf.strip_suffix(b"\n") else {
            return false;
        };
        let last = body.rsplit(|&b| b == b'\n').next().unwrap_or(body);
        let pk = self.key.verifying_key();
        match check_active_line::<P>(last, &pk) {
            LineCheck::Verified { terminator_seq } => terminator_seq == Some(seq),
            // A terminator naming `seq` whose hash recomputes, signed with
            // another key: an archive of this log written before the key
            // was regenerated (`chain verify` reports its signature), not a
            // name planted in a slot.
            LineCheck::BadSignature if earlier_key => {
                serde_json::from_slice::<serde_json::Value>(last).is_ok_and(|v| {
                    v.get("rotate")
                        .and_then(|r| r.get("this_seq"))
                        .and_then(serde_json::Value::as_u64)
                        == Some(seq)
                })
            }
            LineCheck::BadSignature | LineCheck::Invalid => false,
        }
    }

    /// Lot 319 (BUG10's partial): the outcome of the last eviction pass —
    /// `Some(why)` it stopped, `None` it ran — told to the host when it
    /// changes.
    fn note_retention(&mut self, stalled: Option<String>) {
        if stalled == self.retention_stalled {
            return;
        }
        match &stalled {
            Some(why) => warn!(
                log = %self.active_path.display(),
                why = %why,
                "chainlog: the retention is stalled"
            ),
            None => warn!(
                log = %self.active_path.display(),
                "chainlog: the retention runs again"
            ),
        }
        K::Host::retention_stalled(&self.active_path, stalled.as_deref());
        self.retention_stalled = stalled;
    }

    /// Attest a torn-tail repair (a boot-time truncation of this signed log)
    /// into the manifest meta-chain, so the truncation is recorded and an
    /// auditor can tell a legitimate crash-repair from tampering. `role` is
    /// `"active"` or `"manifest"`. The attestation line is itself signed and
    /// chained off the current manifest tail.
    fn attest_torn_repair(
        &mut self,
        role: &str,
        recovered_len: u64,
        dropped_bytes: u64,
        dropped_sha256: String,
    ) -> Result<()> {
        warn!(
            log = %self.active_path.display(),
            role,
            recovered_len,
            dropped_bytes,
            dropped_sha256 = %dropped_sha256,
            "chainlog: torn-tail repair — truncated to the last complete entry; \
             attesting the discard in the manifest"
        );
        self.manifest_append(ManifestEvent::TornTailRepaired {
            role: role.to_string(),
            recovered_len,
            dropped_bytes,
            dropped_sha256,
        })
    }

    /// The terminator hash of archive `seq`, which a fresh empty active
    /// chains off. External audit NN-AUD-110: a newest archive without a
    /// well-formed terminator (a foreign file, or a forged non-hex hash)
    /// made `open` fail, or every append fail on `hex::decode`, at every
    /// boot. It is attested as foreign instead and the active roots at
    /// GENESIS; the verifier still flags the archive.
    fn prior_link_or_genesis(&mut self, seq: u64) -> String {
        let reason = match prior_terminator_hash::<K::Host>(&self.active_path, seq) {
            Ok(h) if is_chain_hash(&h) => return h,
            Ok(h) => format!("terminator entry_hash {h:?} is not a chain hash"),
            Err(e) => format!("{e:#}"),
        };
        let (kind, bytes) =
            slot_kind::<K::Host>(&archive_path(&self.active_path, seq)).unwrap_or(("other", 0));
        error!(
            log = %self.active_path.display(),
            seq,
            reason = %reason,
            "chainlog: newest archive has no usable terminator; rooting the active at GENESIS"
        );
        if let Err(e) = self.manifest_append(ManifestEvent::ForeignArchive {
            seq,
            entry_type: kind.to_string(),
            bytes,
        }) {
            error!(error = %format!("{e:#}"), seq, "chainlog: manifest ForeignArchive append failed");
        }
        GENESIS_PREV_HASH.to_string()
    }

    /// External audit NN-AUD-110: record that the tail adopted at open was
    /// kept without full verification (see [`ManifestEvent::TailUnverified`]).
    /// Non-fatal: a failed attestation must not keep the log closed.
    fn attest_tail_unverified(&mut self, role: &str, entry_hash: &str, reason: &str) {
        warn!(
            log = %self.active_path.display(),
            role,
            entry_hash,
            reason,
            "chainlog: tail line kept without full verification; attesting it in the manifest"
        );
        if let Err(e) = self.manifest_append(ManifestEvent::TailUnverified {
            role: role.to_string(),
            entry_hash: entry_hash.to_string(),
            reason: reason.to_string(),
        }) {
            error!(error = %format!("{e:#}"), role, "chainlog: manifest TailUnverified append failed");
        }
    }

    fn manifest_append(&mut self, event: ManifestEvent) -> Result<()> {
        self.recover_manifest()?;
        let entry = ManifestEntry {
            fmt_ver: CHAINLOG_FMT_V3,
            ts: stamp(self.clock.as_ref()),
            event,
        };
        let line = ManifestLine::sealed(entry, &self.key, &self.manifest_last_hash, P::KIND)?;
        if let Err(e) =
            append_and_fsync::<K::Host>(&self.manifest_path, &to_jsonl(&line)?, self.cfg.file_mode)
        {
            self.manifest_poison = Some(format!("{e:#}"));
            return Err(e);
        }
        self.manifest_last_hash = line.entry_hash;
        Ok(())
    }

    /// Lot 296 (external bug hunt BUG27 for the manifest): after a failed
    /// write or fsync of the manifest, its tail read again before its next
    /// row — as [`Self::recover_active`] for the active file. A row written
    /// whole is the manifest's tail; a fragment is replaced by the row
    /// attesting it ([`Self::replace_torn_manifest_tail`]).
    fn recover_manifest(&mut self) -> Result<()> {
        let Some(cause) = self.manifest_poison.take() else {
            return Ok(());
        };
        let r = self.reread_manifest();
        if r.is_err() && self.manifest_poison.is_none() {
            self.manifest_poison = Some(cause);
        }
        r
    }

    fn reread_manifest(&mut self) -> Result<()> {
        let pubkey = self.key.verifying_key();
        let rec = recover_tail::<K::Host>(&self.manifest_path, &|l| {
            check_manifest_line(l, P::KIND, &pubkey)
        })
        .context("reading the manifest's tail again after a failed write")?;
        if rec.torn {
            self.replace_torn_manifest_tail(&rec)?;
        } else {
            self.manifest_last_hash = rec.tail_hash;
        }
        Ok(())
    }

    /// The manifest's own torn tail, repaired. Its repair is attested in the
    /// manifest itself, so the attesting row (chained off the last complete
    /// row) takes the fragment's place in one positioned write, and the file
    /// is then cut just after it. Lot 296 (external bug hunt BUG39): the
    /// fragment used to be cut first; when the attestation then failed, no
    /// later open found a torn tail to attest. Until the row is written
    /// whole the file still ends in a fragment (the old one, or the old one
    /// under the start of the row), which the next open or append repairs
    /// again: the manifest is never shorter without the row that says so.
    fn replace_torn_manifest_tail(&mut self, rec: &TailRecovery) -> Result<()> {
        warn!(
            log = %self.active_path.display(),
            role = "manifest",
            recovered_len = rec.clean_len,
            dropped_bytes = rec.dropped_bytes,
            dropped_sha256 = %rec.dropped_sha256,
            "chainlog: torn-tail repair — the manifest's fragment replaced by the row \
             attesting its discard"
        );
        let entry = ManifestEntry {
            fmt_ver: CHAINLOG_FMT_V3,
            ts: stamp(self.clock.as_ref()),
            event: ManifestEvent::TornTailRepaired {
                role: "manifest".to_string(),
                recovered_len: rec.clean_len,
                dropped_bytes: rec.dropped_bytes,
                dropped_sha256: rec.dropped_sha256.clone(),
            },
        };
        let line = ManifestLine::sealed(entry, &self.key, &rec.tail_hash, P::KIND)?;
        let text = to_jsonl(&line)?;
        let path = self.manifest_path.clone();
        let replaced = K::Host::open_with_mode(Open::new().write(true), self.cfg.file_mode, &path)
            .and_then(|f| {
                K::Host::write_all_at(&f, text.as_bytes(), rec.clean_len)?;
                f.set_len(rec.clean_len + text.len() as u64)?;
                K::Host::sync_all(&f)
            })
            .with_context(|| format!("replacing the torn tail of {}", path.display()));
        if let Err(e) = replaced {
            self.manifest_poison = Some(format!("{e:#}"));
            return Err(e);
        }
        self.manifest_last_hash = line.entry_hash;
        Ok(())
    }
}

// ── path helpers ────────────────────────────────────────────────────

/// The sealed files of the chain log whose active file is `active`: its
/// archives and its manifest, those that exist (review 81). The agent
/// registers them in `PROTECTED_INODES` at start: until then a sealed
/// archive kept its key only for the boot that rotated it, and a manifest
/// never had one.
pub fn sealed_files(active: &Path) -> Vec<PathBuf> {
    sealed_files_in::<StdHost>(active)
}

/// [`sealed_files`], as the host `H` resolves the names (lot 353: the
/// agent's, beneath the directory it anchored).
pub fn sealed_files_in<H: ChainHost>(active: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = list_archive_seqs_in::<H>(active)
        .unwrap_or_default()
        .into_iter()
        .map(|seq| archive_path(active, seq))
        .collect();
    let manifest = manifest_path_for(active);
    if H::exists(&manifest) {
        out.push(manifest);
    }
    out
}

/// The manifest of the log whose active file is `active`.
pub fn manifest_path(active: &Path) -> PathBuf {
    manifest_path_for(active)
}

/// The archive `seq` of the log whose active file is `active`.
pub fn archive_path_for(active: &Path, seq: u64) -> PathBuf {
    archive_path(active, seq)
}

/// External audit NN-AUD-109: the generation of the active file now — the
/// archive seq it becomes when sealed (1 before any rotation).
pub fn current_generation(active: &Path) -> u64 {
    current_generation_in::<StdHost>(active)
}

/// [`current_generation`], the directory listed by the host `H`.
pub fn current_generation_in<H: ChainHost>(active: &Path) -> u64 {
    scan_max_archive_seq_in::<H>(active)
        .ok()
        .flatten()
        .map_or(1, |m| m + 1)
}

/// Lowest archive seq on disk.
pub fn earliest_archive(active: &Path) -> Option<u64> {
    list_archive_seqs(active).ok()?.into_iter().min()
}

fn manifest_path_for(active: &Path) -> PathBuf {
    let mut s = active.as_os_str().to_os_string();
    s.push(".manifest.jsonl");
    PathBuf::from(s)
}

fn archive_path(active: &Path, seq: u64) -> PathBuf {
    let mut s = active.as_os_str().to_os_string();
    s.push(format!(".{:0w$}", seq, w = SEQ_WIDTH));
    PathBuf::from(s)
}

/// Parse the `.NNNNNN` seq suffix of an archive path whose stem equals
/// `active`'s file name. `None` if `name` is not an archive of `active`.
///
/// External audit EVD-022 (NN-AUD-283, lab PR 190): the suffix is the one
/// [`archive_path`] writes for its value — six digits with leading zeros,
/// or more digits without one (`.1000000` from seq 1,000,000 on). Exactly
/// six digits were accepted, so an archive past seq 999,999 was invisible
/// to listing, eviction, verification and the read verbs. Any other
/// spelling of a number (`.00099`, `.0123456`) is not an archive, nor is a
/// seq of more than [`MAX_SEQ_DIGITS`] digits: every seq listed leaves room
/// for the `+ 1` of the next one.
fn parse_archive_seq(active: &Path, name: &std::ffi::OsStr) -> Option<u64> {
    let base = active.file_name()?.to_str()?;
    let name = name.to_str()?;
    let suffix = name.strip_prefix(base)?.strip_prefix('.')?;
    if !(SEQ_WIDTH..=MAX_SEQ_DIGITS).contains(&suffix.len())
        || !suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let seq = suffix.parse::<u64>().ok()?;
    (format!("{:0w$}", seq, w = SEQ_WIDTH) == suffix).then_some(seq)
}

/// Longest archive seq suffix: 19 digits, below `u64::MAX` (20 digits) by
/// more than any number of rotations (one a second for 10^11 years).
const MAX_SEQ_DIGITS: usize = 19;

/// All present archive seqs for `active`, ascending.
fn list_archive_seqs(active: &Path) -> Result<Vec<u64>> {
    list_archive_seqs_in::<StdHost>(active)
}

/// [`list_archive_seqs`], the directory listed as the host `H` resolves it
/// (lot 353: the agent's writers, beneath the descriptor of the directory
/// they anchored — never through `/proc`).
fn list_archive_seqs_in<H: ChainHost>(active: &Path) -> Result<Vec<u64>> {
    let dir = active.parent().unwrap_or_else(|| Path::new("."));
    let mut seqs = Vec::new();
    let names = match H::read_dir_names(dir) {
        Ok(n) => n,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(seqs),
        Err(e) => return Err(anyhow!(e).context(format!("read_dir {}", dir.display()))),
    };
    for name in names {
        if let Some(seq) = parse_archive_seq(active, &name) {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    Ok(seqs)
}

fn scan_max_archive_seq(active: &Path) -> Result<Option<u64>> {
    scan_max_archive_seq_in::<StdHost>(active)
}

fn scan_max_archive_seq_in<H: ChainHost>(active: &Path) -> Result<Option<u64>> {
    Ok(list_archive_seqs_in::<H>(active)?.into_iter().max())
}

/// R12c-2 (lab PR 270): whether the chain file at `path` still holds, as
/// the line that ends at byte `bytes`, the line whose entry hash is
/// `entry_hash` — a head named earlier still in the chain (`false`: the
/// tail was cut or rewritten since, whatever was appended after). `Err`:
/// the file cannot be read.
///
/// Lot 298 (external bug hunt, BUG11): the line is read back as the anchor
/// reads a head ([`crate::chain_anchor::check_head`]: a window growing from
/// 64 KiB to 16 MiB); a fixed 64 KiB window called an intact line of 64 KiB
/// or more "not held".
///
/// Lot 314 (the third bug hunt, BUG-107): no line ends at byte 0. A head
/// there names nothing written — the genesis, held without a read — or,
/// when another hash, not a line of this file: [`head_line`] says which
/// line a head names. It answered `true` for any hash without reading.
pub fn holds_line_ending_at(path: &Path, bytes: u64, entry_hash: &str) -> Result<bool> {
    holds_line_ending_at_in::<StdHost>(path, bytes, entry_hash)
}

/// [`holds_line_ending_at`], the file opened by the host `H`.
pub fn holds_line_ending_at_in<H: ChainHost>(
    path: &Path,
    bytes: u64,
    entry_hash: &str,
) -> Result<bool> {
    if bytes == 0 {
        return Ok(entry_hash == GENESIS_PREV_HASH);
    }
    let mut f = H::open(Open::new().read(true), path)
        .with_context(|| format!("opening {}", path.display()))?;
    let len = f.metadata()?.len();
    if len < bytes {
        return Ok(false);
    }
    line_at_has_hash(&mut f, bytes, entry_hash)
}

/// Whether the line of `f` ending at byte `end` (`0 < end <=` its length)
/// carries `entry_hash`.
fn line_at_has_hash(f: &mut std::fs::File, end: u64, entry_hash: &str) -> Result<bool> {
    let Some(line) = crate::chain_anchor::line_ending_at(f, end)? else {
        return Ok(false);
    };
    let v: serde_json::Value = match serde_json::from_slice(&line) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    Ok(v.get("entry_hash").and_then(|h| h.as_str()) == Some(entry_hash))
}

/// Lot 314 (the third bug hunt, BUG-107): the line a rotating chain's head
/// (`file`, `bytes`, `entry_hash`, as [`RotatingChainLog::position`] and
/// [`RotatingChainLog::last_hash`] give it) names — `(file, Some(end))`: the
/// line of `file` ending at byte `end`; `(file, None)`: the last line of
/// archive `file`. Right after a rotation the head is (N, 0, H): the active
/// file N is empty and H is the terminator that closed archive N-1, at that
/// archive's end; a reader of (N, 0) held it without reading anything, so
/// the archive's tail could be cut under it. A head rooted at the genesis
/// names nothing written, and (`file` 1 or less, 0) is read as it is
/// ([`holds_line_ending_at`]: only the genesis holds there).
pub fn head_line(file: u64, bytes: u64, entry_hash: &str) -> (u64, Option<u64>) {
    if bytes == 0 && file > 1 && entry_hash != GENESIS_PREV_HASH {
        (file - 1, None)
    } else {
        (file, Some(bytes))
    }
}

/// Lot 314 (BUG-107): whether the last line of the chain file at `path` is
/// the line whose entry hash is `entry_hash` — the terminator a head named
/// right after a rotation ([`head_line`]). An empty file holds no line.
/// `Err`: the file cannot be read.
pub fn holds_last_line(path: &Path, entry_hash: &str) -> Result<bool> {
    holds_last_line_in::<StdHost>(path, entry_hash)
}

/// [`holds_last_line`], the file opened by the host `H`.
pub fn holds_last_line_in<H: ChainHost>(path: &Path, entry_hash: &str) -> Result<bool> {
    let mut f = H::open(Open::new().read(true), path)
        .with_context(|| format!("opening {}", path.display()))?;
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(false);
    }
    line_at_has_hash(&mut f, len, entry_hash)
}

/// R12c (lab PR 270): the fsync [`RotatingChainLog::detach_sync`] left to
/// its caller — of `path`, the chain's active file then.
pub fn sync_detached(path: &Path) -> Result<()> {
    sync_detached_in::<StdHost>(path)
}

/// [`sync_detached`], the file opened by the host `H` (lot 353: the
/// agent's, beneath the directory it anchored).
pub fn sync_detached_in<H: ChainHost>(path: &Path) -> Result<()> {
    let f = H::open(Open::new().append(true), path)
        .with_context(|| format!("opening chainlog {} for fsync", path.display()))?;
    f.sync_all()
        .with_context(|| format!("fsync {}", path.display()))
}

/// The sealed archives of `active`, newest first (highest seq first: the
/// last rotated file holds the newest archived rows). An unreadable
/// directory yields none. External audit NN-AUD-080: the one lister for
/// the readers (the detection store and the admin read verbs).
pub fn archives_newest_first(active: &Path) -> Vec<PathBuf> {
    archives_newest_first_in::<StdHost>(active)
}

/// [`archives_newest_first`], the directory listed by the host `H`.
pub fn archives_newest_first_in<H: ChainHost>(active: &Path) -> Vec<PathBuf> {
    let mut seqs = list_archive_seqs_in::<H>(active).unwrap_or_default();
    seqs.reverse();
    seqs.into_iter()
        .map(|seq| archive_path(active, seq))
        .collect()
}

/// Whether a raw line is a [`TerminatorLine`]: its first key is `rotate`
/// (field order of the struct), which no data line may carry
/// ([`RESERVED_LINE_KEYS`]).
pub fn is_terminator_line(line: &str) -> bool {
    line.starts_with("{\"rotate\":")
}

/// Bound on the archive slots one rotation probes past foreign entries.
const MAX_SLOT_PROBES: u32 = 16;

/// Lot 319: bound on the `ForeignArchive` rows one rotation (or open)
/// writes.
const MAX_FOREIGN_ATTESTED: usize = 64;

/// Lot 319: the bytes read from an archive's end for its terminator (a
/// terminator line is a few hundred bytes).
const OWN_TERMINATOR_WINDOW: u64 = 16 * 1024;

/// Lot 319 (BUG10's partial): an eviction pass that stopped — the archive it
/// could not remove (`None`: the archives could not be listed) and why.
type EvictFailure = (Option<u64>, anyhow::Error);

/// Lot 319 (BUG10's partial): why an eviction pass stopped, for the host —
/// the archive it could not remove (`None`: the archives could not be
/// listed) and the system's error, never a path (the writers' paths go
/// through the anchor's `/proc/self/fd`).
fn stall_reason(at: Option<u64>, e: &anyhow::Error) -> String {
    let cause = e.root_cause();
    match at {
        Some(seq) => format!(
            "the retention stopped at archive {seq}: it cannot be removed ({cause}); the archives \
             past the budget stay and the disk use grows"
        ),
        None => format!(
            "the archives could not be listed ({cause}): no archive is evicted and the disk use \
             grows"
        ),
    }
}

/// What occupies `path`, by `lstat` (a symlink is reported, never
/// followed): `None` if the name is free.
fn slot_kind<H: ChainHost>(path: &Path) -> Option<(&'static str, u64)> {
    let m = H::symlink_metadata(path).ok()?;
    let ft = m.file_type();
    let kind = if ft.is_symlink() {
        "symlink"
    } else if ft.is_file() {
        "file"
    } else if ft.is_dir() {
        "dir"
    } else {
        "other"
    };
    Some((kind, m.len()))
}

/// The next archive slot to try after `taken`: past every archive name on
/// disk, so a foreign entry is never reused or overwritten.
fn next_free_candidate<H: ChainHost>(active: &Path, taken: u64) -> u64 {
    let max = scan_max_archive_seq_in::<H>(active)
        .ok()
        .flatten()
        .unwrap_or(0);
    max.max(taken) + 1
}

/// Create the fresh, empty active file after a rotation. External audit
/// NN-AUD-115: `O_CREAT|O_EXCL` (which also refuses a dangling symlink), so
/// a name that appeared after the rename is an error, never truncated or
/// followed.
fn create_fresh_active<H: ChainHost>(active: &Path, mode: u32) -> Result<()> {
    H::open_with_mode(Open::new().create_new(true).write(true), mode, active)
        .with_context(|| format!("creating fresh active {}", active.display()))?;
    Ok(())
}

/// Lot 370 (02-3.1): an archive the retention removed — its sequence, its
/// terminator's hash, and how long it was kept since its seal (unread:
/// `None`).
type EvictedArchive = (u64, String, Option<std::time::Duration>);

/// Drop oldest archives beyond `max_archives`, returning the
/// `(seq, terminator_hash)` of each evicted file (hash read from the
/// archive's terminator line before unlink, for the manifest record).
/// Each archive's inode is released from the protection first (review 80).
///
/// Lot 296 (external bug hunt BUG10): the archives removed are returned
/// even when the pass then fails (with its error), so each gets its
/// `Evicted` row — they were left without one, read later as an eviction no
/// row attests (`UncorroboratedEviction`) for good. An entry at an archive
/// name that is not a regular file (a directory, a link) is not an archive
/// of this log: it is left in place, reported, and the pass goes on past it
/// (it stopped every later pass, so retention never ran again). A regular
/// archive that cannot be removed still stops the pass: removing the newer
/// ones past it would leave a gap in the chain.
///
/// Lot 319 (BUG10's partial): the failure names the archive the pass could
/// not remove (`None`: the listing failed) — the writer tells its host the
/// retention stalled.
fn evict_excess_archives<H: ChainHost>(
    active: &Path,
    max_archives: usize,
    protection: &dyn ProtectionManager,
) -> (Vec<EvictedArchive>, Option<EvictFailure>) {
    let seqs = match list_archive_seqs_in::<H>(active) {
        Ok(s) => s,
        Err(e) => return (Vec::new(), Some((None, e))),
    };
    if seqs.len() <= max_archives {
        return (Vec::new(), None);
    }
    let drop_n = seqs.len() - max_archives;
    let mut evicted = Vec::new();
    for &seq in seqs.iter().take(drop_n) {
        let path = archive_path(active, seq);
        if let Some((kind, bytes)) = slot_kind::<H>(&path).filter(|(k, _)| *k != "file") {
            error!(
                seq, kind, bytes,
                path = %path.display(),
                "chainlog: a foreign entry holds an archive name past the retention; left in \
                 place, the eviction goes on past it"
            );
            continue;
        }
        let hash = read_terminator_hash::<H>(&path).unwrap_or_default();
        // lot 370 (02-3.1): how long it was kept since its seal (its last
        // write), for the host to tell an eviction a flood forced
        let age = H::symlink_metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| std::time::SystemTime::now().duration_since(t).ok());
        if let Err(e) = protection.release(&path) {
            warn!(
                error = %format!("{e:#}"),
                path = %path.display(),
                "chainlog: could not release an evicted archive's inode from PROTECTED_INODES"
            );
        }
        if let Err(e) = H::remove_file(&path) {
            let e = anyhow!(e).context(format!("evicting archive {}", path.display()));
            return (evicted, Some((Some(seq), e)));
        }
        evicted.push((seq, hash, age));
    }
    (evicted, None)
}

// ── torn tail of an append-only chain file ─────────────────────────

/// What [`repair_torn_tail`] did to a chain file's end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailRepair {
    /// The last line was complete but its `\n` never reached the disk: the
    /// newline was added, nothing dropped.
    Terminated,
    /// A fragment after the last newline did not parse — a write cut short.
    /// It was cut off; `dropped_sha256` fingerprints it for the
    /// attestation.
    Truncated {
        kept_len: u64,
        dropped_len: u64,
        dropped_sha256: String,
    },
}

/// External audit EVD-005, NET-003, DEC-006: a crash, a power loss or
/// ENOSPC between `write` and `fsync` leaves a chain file ending in a
/// fragment with no newline, and the strict readers then refused the file
/// at every later start — the agent would not boot (audit log), the
/// network drain never ran (listener log), deception was off (canary
/// logs).
///
/// Only that final fragment is repaired, never anything before it: a
/// complete line that does not parse is corruption, which stays the
/// reader's error. A fragment that `is_line` accepts gets its missing
/// newline back; any other fragment is cut off, unless nothing would
/// remain — a file with no complete line is left untouched and refused,
/// so no repair ever empties a chain. `None` when the file is missing,
/// empty or already ends in a newline.
///
/// R11b (lab PR 262, review #466 F1): opened through `H`'s open that
/// follows no final symlink and blocks on no FIFO
/// ([`ChainHost::open_with_mode_nofollow`]), and only a regular file is
/// repaired — a link at the name made the writer truncate, or end with a
/// newline, whatever file it pointed at. Nothing is created.
pub fn repair_torn_tail<H: ChainHost>(
    path: &Path,
    is_line: impl Fn(&[u8]) -> bool,
) -> Result<Option<TailRepair>> {
    let mut f = match H::open_with_mode_nofollow(Open::new().read(true).write(true), 0o600, path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if H::is_symlink_refusal(&e) => {
            return Err(anyhow!(
                "{}: a symbolic link, not a chain file — not followed, left untouched",
                path.display()
            ));
        }
        Err(e) => return Err(anyhow!(e).context(format!("opening {}", path.display()))),
    };
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(anyhow!(
            "{}: not a regular file — not a chain file, left untouched",
            path.display()
        ));
    }
    let size = meta.len();
    if size == 0 {
        return Ok(None);
    }
    let mut last = [0u8; 1];
    f.seek(SeekFrom::Start(size - 1))?;
    f.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(None);
    }
    // Walk back to the last newline, a window at a time.
    let mut window = 64 * 1024u64;
    let (fragment_start, fragment) = loop {
        let start = size.saturating_sub(window);
        f.seek(SeekFrom::Start(start))?;
        let mut buf = vec![0u8; (size - start) as usize];
        f.read_exact(&mut buf)?;
        if let Some(nl) = buf.iter().rposition(|&c| c == b'\n') {
            break (start + nl as u64 + 1, buf[nl + 1..].to_vec());
        }
        if start == 0 {
            break (0, buf);
        }
        if window >= TAIL_WINDOW_MAX {
            return Err(anyhow!(
                "{}: no newline in the last {TAIL_WINDOW_MAX} bytes — corrupt, not torn",
                path.display()
            ));
        }
        window = window.saturating_mul(4);
    };
    if is_line(&fragment) {
        f.seek(SeekFrom::End(0))?;
        f.write_all(b"\n")?;
        synced_or_said::<H>(&f, path);
        return Ok(Some(TailRepair::Terminated));
    }
    if fragment_start == 0 {
        return Err(anyhow!(
            "{}: not one complete line ({size} bytes, no newline) — left untouched",
            path.display()
        ));
    }
    f.set_len(fragment_start)
        .with_context(|| format!("truncating the torn tail of {}", path.display()))?;
    synced_or_said::<H>(&f, path);
    Ok(Some(TailRepair::Truncated {
        kept_len: fragment_start,
        dropped_len: fragment.len() as u64,
        dropped_sha256: sha256_hex(&fragment),
    }))
}

/// The review of #544 (F5): the fsync after a repair. The change is made
/// (the cache holds it) when its fsync fails: the repair is returned all the
/// same, so that it is signed — dropped with the error, the next look found
/// a file ending in a newline and the cut was never attested. A crash before
/// the change reaches the disk brings the fragment back, and the next open
/// repairs and attests it again.
fn synced_or_said<H: ChainHost>(f: &std::fs::File, path: &Path) {
    if let Err(e) = H::sync_all(f) {
        warn!(
            error = %e,
            path = %path.display(),
            "chain log: the repair of a torn tail is made but its fsync failed; it is attested \
             all the same"
        );
    }
}

impl TailRepair {
    /// One line for the journal and the attestation.
    pub fn describe(&self) -> String {
        match self {
            TailRepair::Terminated => "a complete last line lacked its newline: added".to_string(),
            TailRepair::Truncated {
                kept_len,
                dropped_len,
                dropped_sha256,
            } => format!(
                "a torn last write ({dropped_len} bytes, sha256 {dropped_sha256}) was cut off; \
                 {kept_len} bytes of complete lines kept"
            ),
        }
    }
}

// ── readers (tail recovery, recovery probe) ─────────────────────────

/// Outcome of an O(1) tail recovery (see [`recover_tail`]).
struct TailRecovery {
    /// `entry_hash` of the last complete, parseable line; GENESIS if the
    /// file is missing / empty / has no parseable line.
    tail_hash: String,
    /// Logical length up to and including the last complete line's `\n`.
    /// Equals the file size when the tail is clean; smaller when a torn
    /// trailing fragment (or unparseable trailing line) was discarded.
    /// This is the byte count the rotation trigger keys on.
    clean_len: u64,
    /// The last complete line is a verified rotation terminator (crash
    /// recovery: a rotation that sealed but didn't finish the rename);
    /// carries its `this_seq`.
    sealed_seq: Option<u64>,
    /// External audit NN-AUD-110: the adopted tail was kept without full
    /// verification (why); the caller attests it.
    unverified: Option<String>,
    /// A trailing byte run past `clean_len` was discarded; the caller MUST
    /// truncate the file to `clean_len` before appending (so the torn bytes
    /// never land mid-chain → would fail `verify_log_set`) AND attest it.
    torn: bool,
    /// Bytes that would be discarded (`file_size - clean_len`); 0 if clean.
    dropped_bytes: u64,
    /// SHA-256 (hex) of the discarded bytes; empty if clean. Recorded in the
    /// repair attestation so an auditor can confirm WHAT was dropped and
    /// tell a legitimate boot repair from tampering.
    dropped_sha256: String,
}

impl TailRecovery {
    /// A clean, empty chain rooted at GENESIS (missing / zero-byte file).
    fn empty() -> Self {
        Self {
            tail_hash: GENESIS_PREV_HASH.to_string(),
            clean_len: 0,
            sealed_seq: None,
            unverified: None,
            torn: false,
            dropped_bytes: 0,
            dropped_sha256: String::new(),
        }
    }
}

/// Largest tail window we read looking for the last complete line. Chain
/// lines are a few hundred bytes, so 256 KiB holds thousands; we grow up
/// to [`TAIL_WINDOW_MAX`] only if a window somehow contains no complete
/// line, then declare the file corrupt rather than torn.
const TAIL_WINDOW: u64 = 256 * 1024;
const TAIL_WINDOW_MAX: u64 = 8 * 1024 * 1024;

/// SHA-256 (hex) of `bytes`. Fingerprints a discarded torn fragment for the
/// repair attestation.
fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Recover a chain file's tail in **O(tail window), not O(file)** — the
/// fix for the BUG-026 boot hang. The old `walk_active` read + JSON-parsed
/// *every* line to recover the tail/size, which re-introduced an unbounded
/// multi-GB boot scan the moment the active file outgrew its rotation cap
/// (a legacy pre-rotation `fim_drift.jsonl` was 1.7 GB / 2.6M lines → ~129 s
/// of boot CPU). Here we seek to EOF and read backward a bounded window,
/// returning the last newline-terminated line that parses.
///
/// Robust to a torn final write (the agent has been SIGKILLed mid-append):
/// a trailing fragment with no terminating newline, or a final line that
/// fails to parse, is discarded and the tail is taken from the last line
/// that *does* parse (`torn` is set so the caller can truncate it away).
///
/// External audit NN-AUD-110: a candidate line must carry a 64-character
/// lowercase hex `entry_hash` (else it is skipped like a torn one) and pass
/// `check`, the typed hash/signature check of the caller. See
/// [`scan_back_for_tail`] for how a failed check is handled.
fn recover_tail<H: ChainHost>(
    path: &Path,
    check: &dyn Fn(&[u8]) -> LineCheck,
) -> Result<TailRecovery> {
    let mut f = match H::open(Open::new().read(true), path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(TailRecovery::empty()),
        Err(e) => {
            return Err(anyhow!(e).context(format!("opening {} for tail recovery", path.display())));
        }
    };
    let size = f.metadata()?.len();
    if size == 0 {
        return Ok(TailRecovery::empty());
    }
    let mut window = TAIL_WINDOW.min(size);
    loop {
        let start = size - window;
        f.seek(SeekFrom::Start(start))
            .with_context(|| format!("seeking in {}", path.display()))?;
        let mut buf = vec![0u8; window as usize];
        f.read_exact(&mut buf)
            .with_context(|| format!("reading tail window of {}", path.display()))?;
        if let Some(rec) = scan_back_for_tail(&buf, start, start == 0, size, check) {
            return Ok(rec);
        }
        if start == 0 {
            // Whole file in the window, no parseable complete line at all →
            // it is all junk: root at GENESIS and drop everything (torn, so
            // the caller truncates to 0 and attests the discard).
            return Ok(TailRecovery {
                tail_hash: GENESIS_PREV_HASH.to_string(),
                clean_len: 0,
                sealed_seq: None,
                unverified: None,
                torn: true,
                dropped_bytes: size,
                dropped_sha256: sha256_hex(&buf),
            });
        }
        if window >= TAIL_WINDOW_MAX {
            return Err(anyhow!(
                "no complete parseable line in the last {TAIL_WINDOW_MAX} bytes of {} — \
                 file appears corrupt, not merely torn",
                path.display()
            ));
        }
        window = window.saturating_mul(4).min(size);
    }
}

/// Outcome of the typed check of one candidate tail line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LineCheck {
    /// Decodes, its `entry_hash` recomputes, its signature verifies.
    /// `Some(this_seq)` for a rotation terminator.
    Verified { terminator_seq: Option<u64> },
    /// Decodes and its hash recomputes, but the signature does not verify
    /// with this agent's key (for example a regenerated key).
    BadSignature,
    /// Does not decode as its line type, or its hash does not recompute.
    Invalid,
}

/// Most trailing lines a recovery cuts for failing [`LineCheck`]. Past it
/// the failure is systematic (a schema or key problem), not a forged tail.
const MAX_TAIL_REJECTS: usize = 16;

/// `entry_hash` shape this writer produces: 64 lowercase hex characters.
fn is_chain_hash(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Typed check of an active-file line (data line or terminator), with the
/// same rule as [`verify_one_file`] (external audit EVD-007/EVD-008: the
/// pre-image its version names, and for v3 its canonical bytes).
fn check_active_line<P: Serialize + DeserializeOwned + ChainPayload>(
    line: &[u8],
    pk: &VerifyingKey,
) -> LineCheck {
    match verify_active_line::<P>(line, pk) {
        Ok((_, ActiveLine::Terminator(rotate))) => LineCheck::Verified {
            terminator_seq: Some(rotate.this_seq),
        },
        Ok((_, ActiveLine::Data)) => LineCheck::Verified {
            terminator_seq: None,
        },
        Err(fault) => fault.check(),
    }
}

/// External audit NN-AUD-112: whether one raw line of an active file or
/// archive is a genuine line of this log (data line or terminator: it
/// decodes, its hash recomputes, its signature verifies, and a v3 line is
/// one of this log, in its canonical bytes). Its link to the line before is
/// the verifier's.
pub fn line_is_genuine<P: Serialize + DeserializeOwned + ChainPayload>(
    line: &[u8],
    pk: &VerifyingKey,
) -> bool {
    matches!(check_active_line::<P>(line, pk), LineCheck::Verified { .. })
}

/// Whether one raw manifest line is a genuine row of the manifest of the
/// log `kind` ([`ChainPayload::KIND`]).
pub fn manifest_line_is_genuine(line: &[u8], kind: &str, pk: &VerifyingKey) -> bool {
    matches!(
        check_manifest_line(line, kind, pk),
        LineCheck::Verified { .. }
    )
}

/// Bytes read from the end of a manifest by [`manifest_tail_events`].
const MANIFEST_TAIL_WINDOW: u64 = 256 * 1024;

/// External audit NN-AUD-109: the genuine events in the last
/// [`MANIFEST_TAIL_WINDOW`] bytes of the manifest of `active`, the log
/// `kind` ([`ChainPayload::KIND`]), newest first. Lines that do not verify
/// are left out.
pub fn manifest_tail_events<H: ChainHost>(
    active: &Path,
    kind: &str,
    pk: &VerifyingKey,
) -> Vec<ManifestEvent> {
    let path = manifest_path_for(active);
    let mut f = match H::open_read_nofollow(&path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let Ok(size) = f.metadata().map(|m| m.len()) else {
        return Vec::new();
    };
    let start = size.saturating_sub(MANIFEST_TAIL_WINDOW);
    let mut buf = Vec::new();
    if f.seek(SeekFrom::Start(start)).is_err() || f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let mut lines: Vec<&[u8]> = buf.split(|&c| c == b'\n').collect();
    // The piece after the last newline is a fragment (or empty); the first
    // piece is cut by the window unless it starts the file.
    lines.pop();
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    lines
        .into_iter()
        .rev()
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            verify_manifest_line(l, kind, pk)
                .ok()
                .map(|(_, m)| m.manifest.event)
        })
        .collect()
}

/// External audit NN-AUD-109: why the active file of `active` counts as
/// deleted — it is absent while the newest archive's `Rotated` row is in
/// the manifest (`tail`, from [`manifest_tail_events`]). The rotation
/// creates the fresh active file before it writes that row, so only a
/// crash between the rename and the create leaves no active file and no
/// row; that state is not reported.
pub fn active_missing(active: &Path, tail: &[ManifestEvent]) -> Option<String> {
    if fs::symlink_metadata(active).is_ok() {
        return None;
    }
    let newest = scan_max_archive_seq(active).ok().flatten()?;
    tail.iter()
        .any(|e| matches!(e, ManifestEvent::Rotated { seq, .. } if *seq == newest))
        .then(|| {
            format!(
                "the active file is gone while archive {newest} was sealed and recorded: it was \
                 deleted after the rotation"
            )
        })
}

/// Typed check of a manifest line of the log `kind`.
fn check_manifest_line(line: &[u8], kind: &str, pk: &VerifyingKey) -> LineCheck {
    match verify_manifest_line(line, kind, pk) {
        Ok(_) => LineCheck::Verified {
            terminator_seq: None,
        },
        Err(fault) => fault.check(),
    }
}

/// Find the last complete, chain-shaped line in `buf` (= file bytes
/// `[buf_start, file_size)`), scanning newest→oldest. `at_bof` means
/// `buf_start == 0`, so the buffer's first segment is a genuine line start
/// rather than a window-split fragment. Returns `None` if no acceptable
/// line is fully contained in `buf` (caller widens the window).
///
/// External audit NN-AUD-110 — what is adopted:
/// - a line without a 64-hex `entry_hash` is skipped like a torn one;
/// - a line that fails `check` ([`LineCheck::Invalid`]) is skipped too, so
///   it is truncated and attested — but at most [`MAX_TAIL_REJECTS`] of
///   them, and never all the chain-shaped lines of a file: past either
///   bound the newest chain-shaped line is kept, marked `unverified`;
/// - a line whose only fault is its signature is kept, marked
///   `unverified` (a regenerated key must not cut a line at every boot);
/// - `sealed_seq` is set only for a terminator that fully verifies.
fn scan_back_for_tail(
    buf: &[u8],
    buf_start: u64,
    at_bof: bool,
    file_size: u64,
    check: &dyn Fn(&[u8]) -> LineCheck,
) -> Option<TailRecovery> {
    let nls: Vec<usize> = buf
        .iter()
        .enumerate()
        .filter_map(|(i, &c)| (c == b'\n').then_some(i))
        .collect();
    let adopt = |nl: usize, h: &str, sealed_seq: Option<u64>, unverified: Option<String>| {
        let clean_len = buf_start + nl as u64 + 1; // include the '\n'
        let torn = clean_len < file_size;
        let dropped = &buf[(nl + 1)..]; // bytes past the adopted line
        TailRecovery {
            tail_hash: h.to_string(),
            clean_len,
            sealed_seq,
            unverified,
            torn,
            dropped_bytes: dropped.len() as u64,
            dropped_sha256: if torn {
                sha256_hex(dropped)
            } else {
                String::new()
            },
        }
    };
    // Newest chain-shaped line that failed `check`: kept as an unverified
    // tail if the walk hits one of the bounds above.
    let mut newest_rejected: Option<(usize, String)> = None;
    let mut rejects = 0usize;
    // Bytes after the final '\n' are an un-terminated trailing fragment;
    // they are never a candidate (no terminating newline). Walk the
    // newline-terminated lines from the end.
    for k in (0..nls.len()).rev() {
        let nl = nls[k];
        let line_start = if k == 0 {
            // The first newline's line begins at BOF only when the window
            // starts at BOF; otherwise its head is outside the window and
            // this (and every older) line is not fully contained → widen.
            if at_bof {
                0
            } else {
                return None;
            }
        } else {
            nls[k - 1] + 1
        };
        let line = &buf[line_start..nl];
        if line.is_empty() {
            continue;
        }
        // Every line type (data / terminator / manifest) carries a
        // top-level `entry_hash`; anything else is torn/corrupt/foreign.
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        let Some(h) = v.get("entry_hash").and_then(|h| h.as_str()) else {
            continue;
        };
        if !is_chain_hash(h) {
            continue;
        }
        match check(line) {
            LineCheck::Verified { terminator_seq } => {
                return Some(adopt(nl, h, terminator_seq, None));
            }
            LineCheck::BadSignature => {
                return Some(adopt(
                    nl,
                    h,
                    None,
                    Some("signature does not verify with this agent's key".to_string()),
                ));
            }
            LineCheck::Invalid => {
                if newest_rejected.is_none() {
                    newest_rejected = Some((nl, h.to_string()));
                }
                rejects += 1;
                if rejects > MAX_TAIL_REJECTS {
                    break;
                }
            }
        }
    }
    // Reached BOF (or the reject bound) without a verified line: keep the
    // newest chain-shaped line rather than cut a whole run of them.
    let (nl, h) = newest_rejected?;
    Some(adopt(
        nl,
        &h,
        None,
        Some(format!(
            "{rejects} trailing line(s) fail hash verification; none cut"
        )),
    ))
}

/// Truncate `path` to `len` bytes (+ fsync) to drop a torn trailing fragment
/// recovered by [`recover_tail`]. Truncating the agent's own (LSM-protected)
/// log is safe: the agent is caller-exempt from its own `inode_setattr` deny
/// hook (PHASE_D_002 — `agent-ebpf/src/inode_protect.rs`), and `set_len`
/// touches no directory entry, so no `+i` dance is required.
fn truncate_file<H: ChainHost>(path: &Path, len: u64) -> Result<()> {
    let f = H::open(Open::new().write(true), path)
        .with_context(|| format!("opening {} to truncate torn tail", path.display()))?;
    f.set_len(len)
        .with_context(|| format!("truncating {} to {len} bytes", path.display()))?;
    f.sync_all()
        .with_context(|| format!("fsync after truncating {}", path.display()))?;
    Ok(())
}

/// If `line` is a terminator, return its `entry_hash`.
/// Fuzzing entry (see `crate::fuzz_api`).
#[doc(hidden)]
pub fn fuzz_terminator_entry_hash(line: &str) -> Option<String> {
    terminator_entry_hash(line)
}

fn terminator_entry_hash(line: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    if v.get("rotate").is_some() {
        v.get("entry_hash")
            .and_then(|h| h.as_str())
            .map(str::to_string)
    } else {
        None
    }
}

/// Read the terminator `entry_hash` from the last line of a sealed
/// archive file.
fn read_terminator_hash<H: ChainHost>(path: &Path) -> Result<String> {
    let f = H::open(Open::new().read(true), path)
        .with_context(|| format!("opening archive {}", path.display()))?;
    let mut last_term: Option<String> = None;
    for line in BufReader::new(f).lines() {
        let line = line.with_context(|| format!("reading {}", path.display()))?;
        if let Some(h) = terminator_entry_hash(&line) {
            last_term = Some(h);
        }
    }
    last_term.ok_or_else(|| anyhow!("archive {} has no terminator", path.display()))
}

/// The terminator hash of archive `seq` (used to root a fresh
/// post-rotation active file's first line in the meta-chain).
fn prior_terminator_hash<H: ChainHost>(active: &Path, seq: u64) -> Result<String> {
    read_terminator_hash::<H>(&archive_path(active, seq))
}

// ── multi-file verifier ─────────────────────────────────────────────

/// Outcome of [`verify_log_set`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSetReport {
    /// Lowest archive seq still on disk. `> 0` means seqs `0..earliest`
    /// were retention-evicted (corroborated by the manifest), NOT lost.
    pub earliest_retained_seq: u64,
    /// Number of sealed archives verified.
    pub archives_verified: usize,
    /// Records across all verified files (data lines, excl. terminators).
    pub total_records: u64,
    /// External audit NN-AUD-109: manifest checkpoints found reachable.
    pub checkpoints_verified: usize,
    /// External audit EVD-008 (lab PR 204): lines in the format from before
    /// v3 (data lines, terminators and manifest rows), verified with the
    /// untagged pre-image they were signed with. Every line after them is v3.
    pub legacy_lines: u64,
    /// External audit EVD-007 (lab PR 204): of those, the lines whose bytes
    /// are not their canonical serialisation (a key the type does not have,
    /// another key order or spelling): they verify as they always did, but
    /// the signature does not cover those bytes.
    pub non_canonical_legacy: u64,
}

/// Why a chainlog set failed verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LogSetError {
    #[error("file {file}: entry {idx}: prev_hash {got} != expected {expected}")]
    PrevHashMismatch {
        file: String,
        idx: usize,
        got: String,
        expected: String,
    },
    #[error(
        "file {file}: entry {idx}: entry_hash mismatch (recomputed {recomputed}, stored {stored})"
    )]
    EntryHashMismatch {
        file: String,
        idx: usize,
        recomputed: String,
        stored: String,
    },
    /// The hash is checked first: a line that fails here is as it was
    /// written, and another key than this agent's signed it — or it was
    /// forged (lab PR 256: the class named).
    #[error(
        "file {file}: entry {idx}: signature invalid (its entry_hash recomputes: the line is as \
         it was written, but this agent's key did not sign it — another key did, or it was \
         forged)"
    )]
    SignatureInvalid { file: String, idx: usize },
    /// External audit EVD-007 (NN-AUD-273, lab PR 204): a v3 line whose hash
    /// and signature verify, but whose bytes are not the serialisation of
    /// what they decode to — a key added, keys reordered, a value spelled
    /// another way. The signature covers the decoded line, not those bytes.
    #[error(
        "file {file}: entry {idx}: a v3 line not in its canonical form (the bytes on disk are \
         not what the agent wrote: a key added, reordered or re-spelled)"
    )]
    NonCanonicalLine { file: String, idx: usize },
    /// External audit EVD-008 (NN-AUD-274, lab PR 204): a line in the format
    /// from before v3 after a v3 line of the same set or manifest. The
    /// agent writes only v3; the untagged pre-image is accepted only for
    /// the lines written before the upgrade.
    #[error(
        "file {file}: entry {idx}: a line in the old format (v1/v2, untagged pre-image) after \
         v3 lines"
    )]
    LegacyAfterV3 { file: String, idx: usize },
    #[error("archive sequence gap: expected seq {expected}, found {found}")]
    SequenceGap { expected: u64, found: u64 },
    #[error("archive {seq}: terminator this_seq {got} != {seq}")]
    TerminatorSeqMismatch { seq: u64, got: u64 },
    #[error("evicted prefix seq {seq} not corroborated by the manifest")]
    UncorroboratedEviction { seq: u64 },
    #[error("file {file}: malformed line {idx}: {reason}")]
    Malformed {
        file: String,
        idx: usize,
        reason: String,
    },
    /// Lot 298 (external bug hunt, BUG29): a line after the file's
    /// terminator. The writer seals a file with its terminator and appends
    /// nothing after it; lines there (genuine ones replayed from the next
    /// file, a second terminator) are not the chain's.
    #[error(
        "file {file}: entry {idx}: a line after the file's terminator (a sealed file ends at its \
         terminator: lines replayed or appended after it)"
    )]
    LineAfterTerminator { file: String, idx: usize },
    /// Lot M13: the manifest records the rotation of archive `seq`, past
    /// the newest archive on disk, and no eviction of it: the newest
    /// archives were removed.
    #[error(
        "{file}: archive {seq} was sealed and recorded (its `Rotated` row) and is not on disk, \
         with no `Evicted` row: the newest archives were removed"
    )]
    RotatedArchiveMissing { file: String, seq: u64 },
    /// Lot M13: the set rotated during each of `passes` passes of the
    /// verifier ([`verify_log_set`]): not verified as one state — verify
    /// again.
    #[error(
        "{file}: the log set rotated during each of {passes} passes of the verifier — not \
         verified as one state; verify again"
    )]
    SetKeptRotating { file: String, passes: u32 },
    /// External audit NN-AUD-109: the active file is gone after a completed
    /// rotation (see [`active_missing`]).
    #[error("active file {file} is missing: {reason}")]
    ActiveMissing { file: String, reason: String },
    /// External audit EVD-017 (NN-AUD-280, lab PR 190): a sealed archive
    /// without its terminator line — empty, or cut before its last line.
    /// The verifier hit an `expect` here and `nn-admin chain verify`
    /// aborted before it reported any chain.
    #[error(
        "archive {seq} ({file}) has no terminator: it is empty or was cut before its last line"
    )]
    ArchiveWithoutTerminator { file: String, seq: u64 },
    /// External audit NN-AUD-109: a manifest checkpoint names a line that
    /// is no longer there — the file was deleted, emptied, cut or
    /// rewritten below it.
    #[error(
        "file {file}: the manifest checkpoint of generation {seq} (line ending at byte {bytes}, \
         entry_hash {tail_hash}) is unreachable: {reason}"
    )]
    CheckpointUnreachable {
        file: String,
        seq: u64,
        bytes: u64,
        tail_hash: String,
        reason: String,
    },
}

/// What a full read of the manifest yields for [`verify_log_set`].
#[derive(Default)]
struct ManifestFacts {
    /// `Evicted` seq → attested terminator hash.
    evicted: std::collections::BTreeMap<u64, String>,
    /// Seqs with a `Rotated` row.
    rotated: std::collections::BTreeSet<u64>,
    /// `ActiveCheckpoint` rows: (generation, bytes, tail_hash).
    checkpoints: Vec<(u64, u64, String)>,
    /// Manifest rows in the format from before v3, and those of them not in
    /// canonical form (see [`LogSetReport`]).
    legacy_lines: u64,
    non_canonical_legacy: u64,
}

/// Verify the entire rotation set for `active_path` end-to-end against
/// `pubkey`: every sealed archive in seq order, then the active file,
/// carrying `expected_prev` across terminator boundaries (GENESIS only
/// for seq 0). A retention-evicted prefix is accepted **only** if the
/// signed manifest carries an `Evicted` row for each missing seq.
///
/// External audit NN-AUD-109: the suffix is bounded too. The manifest is
/// verified whole; every [`ManifestEvent::ActiveCheckpoint`] must name a
/// line still there (by end offset and hash) in the archive or active file
/// of its generation, and the active file may be absent only when the
/// newest archive has no `Rotated` row yet (the crash window between the
/// rename and the create).
///
/// External audit EVD-007/EVD-008 (lab PR 204): every line is checked with
/// the pre-image its version names ([`CHAINLOG_FMT_V3`] for new lines, the
/// untagged one for v1/v2 lines) and, for v3, its canonical bytes; no line in
/// the old format may follow a v3 line of the set (data lines and
/// terminators) or of the manifest.
///
/// Lot M13: the set is read while its writer may rotate it — an archive
/// renamed, the fresh active file created, the oldest archive evicted.
/// A pass that listed the archives before a rotation and read the active
/// file after it verified a prefix of the chain: every row of the archive
/// it did not list was missing from an `Ok` report (the actions chain's
/// test saw 446 of 482 rows, its rotation thread rotating at the verify).
/// So the archives' names are taken before and after each pass, and a pass
/// during which they changed is done again ([`VERIFY_PASSES`] at most; then [`LogSetError::SetKeptRotating`]):
/// an `Ok` is never of two states of the set. (The manifest's `Evicted`
/// rows follow the archives' removal: a pass during the retention can still
/// see one removed before its row — a false break, never a shorter `Ok`.)
pub fn verify_log_set<P: Serialize + DeserializeOwned + ChainPayload>(
    active_path: &Path,
    pubkey: &VerifyingKey,
) -> Result<LogSetReport, LogSetError> {
    let mut before = set_state(active_path);
    for _ in 0..VERIFY_PASSES {
        let pass = verify_log_set_once::<P>(active_path, pubkey);
        let after = set_state(active_path);
        if after == before {
            return pass;
        }
        before = after;
    }
    Err(LogSetError::SetKeptRotating {
        file: active_path.display().to_string(),
        passes: VERIFY_PASSES,
    })
}

/// Lot M13: the passes [`verify_log_set`] makes at most over a set that
/// rotates while it is read.
pub const VERIFY_PASSES: u32 = 4;

/// Lot M13: what each rotation changes in a set — its archives' names (its
/// rename adds one, its eviction removes the oldest). A pass that saw the
/// same names before and after it read one state: no rename came between
/// its listing and its read of the active file.
fn set_state(active_path: &Path) -> Result<Vec<u64>, String> {
    list_archive_seqs(active_path).map_err(|e| format!("{e:#}"))
}

/// One pass of [`verify_log_set`] over the set as it is now.
fn verify_log_set_once<P: Serialize + DeserializeOwned + ChainPayload>(
    active_path: &Path,
    pubkey: &VerifyingKey,
) -> Result<LogSetReport, LogSetError> {
    let seqs = list_archive_seqs(active_path).map_err(|e| LogSetError::Malformed {
        file: active_path.display().to_string(),
        idx: 0,
        reason: e.to_string(),
    })?;
    let earliest_retained_seq = seqs.first().copied().unwrap_or(0);

    // Archive seqs start at 1 (the first sealed file, ex-active, which is
    // the ONLY genesis-rooted file). `earliest <= 1` ⇒ nothing was evicted
    // ⇒ the set roots at GENESIS. `earliest > 1` ⇒ seqs `1..earliest` were
    // retention-evicted; the SIGNED manifest (whose own chain + signatures
    // are verified inside `verify_manifest`) must attest each
    // dropped seq, and the earliest retained archive is rooted on the
    // manifest's attested terminator hash of its now-absent predecessor —
    // NOT on the file's own claimed prev_hash (which would make the
    // first-line boundary check a tautology and let a forged predecessor
    // link slide through).
    let mut expected_prev = GENESIS_PREV_HASH.to_string();
    // External audit NN-AUD-109: the manifest is read whole every time —
    // its checkpoints and `Rotated` rows bound the suffix of the set.
    let facts = verify_manifest(active_path, P::KIND, pubkey)?;
    let evicted = &facts.evicted;
    if earliest_retained_seq > 1 {
        // External audit EVD-022 (lab PR 190): the first seq below the
        // earliest archive without an `Evicted` row, found over the
        // manifest's rows — not by counting up to a seq an archive name may
        // put at 10^18.
        let mut next = 1u64;
        for &seq in evicted.range(1..earliest_retained_seq).map(|(s, _)| s) {
            if seq != next {
                break;
            }
            next += 1;
        }
        if next < earliest_retained_seq {
            return Err(LogSetError::UncorroboratedEviction { seq: next });
        }
        expected_prev = evicted.get(&(earliest_retained_seq - 1)).cloned().ok_or(
            LogSetError::UncorroboratedEviction {
                seq: earliest_retained_seq - 1,
            },
        )?;
    }

    let mut total_records = 0u64;
    let mut legacy_lines = facts.legacy_lines;
    let mut non_canonical_legacy = facts.non_canonical_legacy;
    // External audit EVD-008: one format history for the whole set.
    let mut seen_v3 = false;
    let active_gen = seqs.last().map_or(1, |m| m + 1);
    let mut checkpoints_verified = 0usize;
    // Checkpoints of generations past the active one: newer archives gone.
    if let Some((seq, bytes, tail_hash)) =
        facts.checkpoints.iter().find(|(g, _, _)| *g > active_gen)
    {
        return Err(LogSetError::CheckpointUnreachable {
            file: active_path.display().to_string(),
            seq: *seq,
            bytes: *bytes,
            tail_hash: tail_hash.clone(),
            reason: format!(
                "generation {seq} is past the active file's ({active_gen}): the newest archives \
                 were removed"
            ),
        });
    }
    let checkpoints_of = |g: u64| -> Vec<(u64, String)> {
        facts
            .checkpoints
            .iter()
            .filter(|(cg, _, _)| *cg == g)
            .map(|(_, b, h)| (*b, h.clone()))
            .collect()
    };

    // Sealed archives, ascending, contiguous.
    let mut prev_seq: Option<u64> = None;
    for &seq in &seqs {
        if let Some(p) = prev_seq {
            if seq != p + 1 {
                return Err(LogSetError::SequenceGap {
                    expected: p + 1,
                    found: seq,
                });
            }
        }
        let path = archive_path(active_path, seq);
        let wanted = checkpoints_of(seq);
        let walk = verify_one_file::<P>(
            &path,
            &expected_prev,
            pubkey,
            Some(seq),
            &wanted,
            &mut seen_v3,
        )?;
        total_records += walk.records;
        legacy_lines += walk.legacy_lines;
        non_canonical_legacy += walk.non_canonical_legacy;
        checkpoints_verified += reach_checkpoints(&path, seq, &wanted, &walk)?;
        expected_prev = walk
            .terminator
            .ok_or_else(|| LogSetError::ArchiveWithoutTerminator {
                file: path.display().to_string(),
                seq,
            })?;
        prev_seq = Some(seq);
    }

    // Lot M13: a `Rotated` row past the newest archive on disk, that no
    // `Evicted` row answers: that archive was sealed and recorded, and is
    // gone — with an empty active file after it (a rotation's state until
    // the next row), nothing else in the set said so.
    let newest = seqs.last().copied().unwrap_or(0);
    if let Some(&seq) = facts
        .rotated
        .range(newest.saturating_add(1)..)
        .find(|s| !evicted.contains_key(s))
    {
        return Err(LogSetError::RotatedArchiveMissing {
            file: active_path.display().to_string(),
            seq,
        });
    }

    // Active file (no terminator). External audit NN-AUD-109: missing is an
    // empty chain only when nothing says it existed.
    if fs::symlink_metadata(active_path).is_err() {
        let rotated_newest = seqs.last().is_some_and(|m| facts.rotated.contains(m));
        if rotated_newest {
            return Err(LogSetError::ActiveMissing {
                file: active_path.display().to_string(),
                reason: format!(
                    "archive {} was sealed and recorded, so its successor was created",
                    seqs.last().copied().unwrap_or_default()
                ),
            });
        }
    }
    let wanted = checkpoints_of(active_gen);
    let walk = verify_one_file::<P>(
        active_path,
        &expected_prev,
        pubkey,
        None,
        &wanted,
        &mut seen_v3,
    )?;
    total_records += walk.records;
    legacy_lines += walk.legacy_lines;
    non_canonical_legacy += walk.non_canonical_legacy;
    checkpoints_verified += reach_checkpoints(active_path, active_gen, &wanted, &walk)?;

    Ok(LogSetReport {
        earliest_retained_seq,
        archives_verified: seqs.len(),
        total_records,
        checkpoints_verified,
        legacy_lines,
        non_canonical_legacy,
    })
}

/// What [`verify_recent`] checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentReport {
    /// Lines verified (data lines and a terminator).
    pub lines: u64,
    /// Bytes of the active file covered.
    pub bytes: u64,
    /// The window covered the whole active file (its first line's link to
    /// the previous file was checked too, when that file is still there).
    pub whole_file: bool,
}

/// Where a line of an active file is (lab PR 256): the offset of its first
/// byte in the file, its line number (from 1) when the check read the file
/// from its start, and its `ts` when that is a plain timestamp. The window
/// of [`verify_recent`] starts inside a file longer than it, where the
/// index of a line in the window (`entry 0`) was not its place in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinePos {
    pub offset: u64,
    pub line: Option<u64>,
    pub ts: Option<String>,
}

impl std::fmt::Display for LinePos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.line, &self.ts) {
            (Some(n), Some(ts)) => write!(f, "line {n} (byte {}, ts {ts})", self.offset),
            (Some(n), None) => write!(f, "line {n} (byte {})", self.offset),
            (None, Some(ts)) => write!(f, "the line at byte {} (ts {ts})", self.offset),
            (None, None) => write!(f, "the line at byte {}", self.offset),
        }
    }
}

/// The `ts` of a line that failed verification, when it is a plain
/// timestamp (`2026-10-20T08:35:00.123456Z`: digits, `-:.+TZ`, at most 40
/// bytes). Nothing else of such a line goes into the journal or the signed
/// finding.
fn plain_ts(line: &serde_json::Value) -> Option<String> {
    let ts = line.get("ts")?.as_str()?;
    let plain = !ts.is_empty()
        && ts.len() <= 40
        && ts
            .bytes()
            .all(|b| b.is_ascii_digit() || b"-:.+TZ".contains(&b));
    plain.then(|| ts.to_string())
}

/// How a line breaks the chain ([`RecentError::Broken`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineBreak {
    /// Its `entry_hash` does not recompute: its content changed after it
    /// was written.
    ContentAltered { recomputed: String, stored: String },
    /// Its `prev_hash` is not the `entry_hash` of the line before it: a line
    /// was removed, inserted or moved.
    LinkBroken { got: String, expected: String },
    /// Not a line of this log: not JSON, not its line type, a format this
    /// reader does not know, a signature that is not 64 bytes of base64.
    Malformed { reason: String },
    /// External audit EVD-007: a v3 line whose bytes are not its canonical
    /// serialisation.
    NotCanonical,
    /// External audit EVD-008: a line in the old format after a v3 line.
    LegacyAfterV3,
}

impl std::fmt::Display for LineBreak {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LineBreak::ContentAltered { recomputed, stored } => write!(
                f,
                "its entry_hash does not recompute (recomputed {recomputed}, stored {stored}): \
                 the line was altered after it was written"
            ),
            LineBreak::LinkBroken { got, expected } => write!(
                f,
                "its prev_hash {got} is not the entry_hash {expected} of the line before it: a \
                 line was removed, inserted or moved"
            ),
            LineBreak::Malformed { reason } => write!(f, "a malformed line ({reason})"),
            LineBreak::NotCanonical => write!(
                f,
                "a v3 line not in its canonical form (the bytes on disk are not what the agent \
                 wrote: a key added, reordered or re-spelled)"
            ),
            LineBreak::LegacyAfterV3 => write!(
                f,
                "a line in the old format (v1/v2, untagged pre-image) after v3 lines"
            ),
        }
    }
}

/// Lines of a window another key signed ([`RecentError::SignedByAnotherKey`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignLines {
    pub file: String,
    /// Those lines.
    pub count: u64,
    /// The lines of the window, those included.
    pub checked: u64,
    pub first: LinePos,
    pub last: LinePos,
    /// The first 8 hex digits of the agent's public key (`agent.sig.pub`).
    pub key: String,
}

/// The first line that breaks the chain otherwise ([`RecentError::Broken`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenLine {
    pub file: String,
    pub pos: LinePos,
    pub line_break: LineBreak,
    /// Lines before it another key signed ([`RecentError::SignedByAnotherKey`]).
    pub signed_by_another_key_before: u64,
}

/// Why the bounded boot check of a rotating log failed ([`verify_recent`],
/// lab PR 256): the class, and where. Every one is a `chain_verify_failed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecentError {
    /// Lines of the window whose `entry_hash` recomputes and whose link to
    /// the line before them is intact, but whose signature does not verify
    /// with the agent's key: written under another key (a regenerated
    /// agent key, another agent or a test run writing the file) or forged.
    /// Counted over the whole window, the first and the last named.
    SignedByAnotherKey(Box<ForeignLines>),
    /// The first line that breaks the chain otherwise; the check stops
    /// there, as before.
    Broken(Box<BrokenLine>),
    /// The file could not be read.
    Unreadable { file: String, reason: String },
}

impl RecentError {
    /// The class, for the signed `chain_verify` entry.
    pub fn class(&self) -> &'static str {
        match self {
            RecentError::SignedByAnotherKey(_) => "signed_by_another_key",
            RecentError::Broken(b) => match b.line_break {
                LineBreak::ContentAltered { .. } => "content_altered",
                LineBreak::LinkBroken { .. } => "link_broken",
                LineBreak::Malformed { .. } => "malformed",
                LineBreak::NotCanonical => "not_canonical",
                LineBreak::LegacyAfterV3 => "legacy_after_v3",
            },
            RecentError::Unreadable { .. } => "unreadable",
        }
    }
}

impl std::fmt::Display for RecentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecentError::SignedByAnotherKey(l) => {
                let ForeignLines {
                    file,
                    count,
                    checked,
                    first,
                    last,
                    key,
                } = l.as_ref();
                if *count == 1 {
                    write!(
                        f,
                        "file {file}: 1 of the {checked} lines checked is signed by another \
                         key, {first}: its entry_hash recomputes and its link to the line before \
                         it is intact, but its signature does not verify with this agent's key \
                         (agent.sig.pub {key}…)"
                    )?;
                } else {
                    write!(
                        f,
                        "file {file}: {count} of the {checked} lines checked are signed by \
                         another key, from {first} to {last}: each one's entry_hash recomputes \
                         and its link to the line before it is intact, but its signature does \
                         not verify with this agent's key (agent.sig.pub {key}…)"
                    )?;
                }
                write!(
                    f,
                    " — written under another key (a regenerated agent key, another agent or a \
                     test run writing this file), or forged"
                )
            }
            RecentError::Broken(b) => {
                let BrokenLine {
                    file,
                    pos,
                    line_break,
                    signed_by_another_key_before,
                } = b.as_ref();
                write!(f, "file {file}: {pos}: {line_break}")?;
                match signed_by_another_key_before {
                    0 => Ok(()),
                    1 => write!(
                        f,
                        "; before it, 1 line of the window signed by another key (its hash \
                         and link intact)"
                    ),
                    n => write!(
                        f,
                        "; before it, {n} lines of the window signed by another key (their \
                         hash and link intact)"
                    ),
                }
            }
            RecentError::Unreadable { file, reason } => {
                write!(f, "file {file}: cannot be read: {reason}")
            }
        }
    }
}

impl std::error::Error for RecentError {}

/// External audit NN-AUD-112: the bounded check the agent runs on each
/// rotating log after it starts — every line in the last `max_bytes` of
/// the active file must verify (hash and signature) and link to the line
/// before it. The full check of the set is [`verify_log_set`]
/// (`nn-admin chain verify`).
///
/// Lab PR 256: a failure says its class and where it is
/// ([`RecentError`]). A line whose hash recomputes and whose link holds
/// but whose signature does not verify with this key is counted, and the
/// check goes on to the end of the window: the report names how many of
/// the lines checked another key signed, the first and the last (lot 255:
/// an e2e fixture's agent had appended its rows, under its own key, to the
/// installed agent's log). Any other break stops the check at the first, as
/// before. Lines are placed by byte offset in the file, and by line number
/// when the window starts at the top of the file.
pub fn verify_recent<P: Serialize + DeserializeOwned + ChainPayload, H: ChainHost>(
    active: &Path,
    pubkey: &VerifyingKey,
    max_bytes: u64,
) -> Result<RecentReport, RecentError> {
    let file = active.display().to_string();
    let unreadable = |reason: String| RecentError::Unreadable {
        file: file.clone(),
        reason,
    };
    let generation = current_generation_in::<H>(active);
    let mut f = match H::open_read_nofollow(active) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RecentReport {
                lines: 0,
                bytes: 0,
                whole_file: true,
            });
        }
        Err(e) => return Err(unreadable(e.to_string())),
    };
    let len = f.metadata().map_err(|e| unreadable(e.to_string()))?.len();
    let start = len.saturating_sub(max_bytes);
    let mut buf = Vec::new();
    f.seek(SeekFrom::Start(start))
        .and_then(|_| f.read_to_end(&mut buf))
        .map_err(|e| unreadable(e.to_string()))?;
    let mut body: &[u8] = &buf;
    let mut at = start;
    if start > 0 {
        // The first piece is cut by the window.
        let Some(nl) = body.iter().position(|&c| c == b'\n') else {
            return Ok(RecentReport {
                lines: 0,
                bytes: 0,
                whole_file: false,
            });
        };
        at += nl as u64 + 1;
        body = &body[nl + 1..];
    }
    let covered = len - at;
    // The link of the first line, known only when the window starts the file
    // and no rotation ran while it was read.
    let mut expected: Option<String> =
        if start == 0 && current_generation_in::<H>(active) == generation {
            if generation == 1 {
                Some(GENESIS_PREV_HASH.to_string())
            } else {
                read_terminator_hash::<H>(&archive_path(active, generation - 1)).ok()
            }
        } else {
            None
        };
    // Complete lines only: a last write cut short is the open's to repair.
    let complete = body
        .iter()
        .rposition(|&c| c == b'\n')
        .map_or(&body[..0], |i| &body[..i]);
    let mut lines = 0u64;
    // External audit EVD-008: no old-format line after a v3 one.
    let mut seen_v3 = false;
    // Lab PR 256: the lines another key signed (count, first, last).
    let mut foreign: Option<(u64, LinePos, LinePos)> = None;
    let mut offset = at;
    let broken = |pos: LinePos, line_break: LineBreak, before: u64| {
        RecentError::Broken(Box::new(BrokenLine {
            file: file.clone(),
            pos,
            line_break,
            signed_by_another_key_before: before,
        }))
    };
    for (idx, line) in complete.split(|&c| c == b'\n').enumerate() {
        let line_at = offset;
        offset += line.len() as u64 + 1;
        if line.is_empty() {
            continue;
        }
        let before = foreign.as_ref().map_or(0, |(n, _, _)| *n);
        let pos = |value: Option<&serde_json::Value>| LinePos {
            offset: line_at,
            line: (start == 0).then_some(idx as u64 + 1),
            ts: value.and_then(plain_ts),
        };
        let value: serde_json::Value = match serde_json::from_slice(line) {
            Ok(v) => v,
            Err(e) => {
                return Err(broken(
                    pos(None),
                    LineBreak::Malformed {
                        reason: format!("not JSON: {e}"),
                    },
                    before,
                ));
            }
        };
        let ok = match verify_active_line::<P>(line, pubkey) {
            Ok((ok, _)) => ok,
            Err(LineFault::SigInvalid(ok)) => {
                let here = pos(Some(&value));
                foreign = Some(match foreign.take() {
                    None => (1, here.clone(), here),
                    Some((n, first, _)) => (n + 1, first, here),
                });
                ok
            }
            Err(LineFault::EntryHash { recomputed, stored }) => {
                return Err(broken(
                    pos(Some(&value)),
                    LineBreak::ContentAltered { recomputed, stored },
                    before,
                ));
            }
            Err(LineFault::NonCanonical) => {
                return Err(broken(pos(Some(&value)), LineBreak::NotCanonical, before));
            }
            Err(LineFault::Malformed(reason) | LineFault::SigMalformed(reason)) => {
                return Err(broken(
                    pos(Some(&value)),
                    LineBreak::Malformed { reason },
                    before,
                ));
            }
        };
        match ok.pre_image {
            PreImage::V3 => seen_v3 = true,
            PreImage::Legacy if seen_v3 => {
                return Err(broken(pos(Some(&value)), LineBreak::LegacyAfterV3, before));
            }
            PreImage::Legacy => {}
        }
        if let Some(want) = &expected {
            if &ok.prev_hash != want {
                return Err(broken(
                    pos(Some(&value)),
                    LineBreak::LinkBroken {
                        got: ok.prev_hash,
                        expected: want.clone(),
                    },
                    before,
                ));
            }
        }
        expected = Some(ok.entry_hash);
        lines += 1;
    }
    if let Some((count, first, last)) = foreign {
        return Err(RecentError::SignedByAnotherKey(Box::new(ForeignLines {
            file,
            count,
            checked: lines,
            first,
            last,
            key: hex::encode(&pubkey.to_bytes()[..4]),
        })));
    }
    Ok(RecentReport {
        lines,
        bytes: covered,
        whole_file: start == 0,
    })
}

/// External audit NN-AUD-109: every checkpoint of `generation` must name a
/// line of `file` (by its end offset and hash). Returns how many did.
fn reach_checkpoints(
    file: &Path,
    generation: u64,
    checkpoints: &[(u64, String)],
    walk: &FileWalk,
) -> Result<usize, LogSetError> {
    for (bytes, tail_hash) in checkpoints {
        let reason = match walk.line_ends.get(bytes) {
            Some(h) if h == tail_hash => continue,
            Some(h) => format!("the line ending there is {h}"),
            None if walk.len < *bytes => {
                format!(
                    "the file is {} bytes: it was emptied, deleted or cut",
                    walk.len
                )
            }
            None => "no line ends there: the file was rewritten".to_string(),
        };
        return Err(LogSetError::CheckpointUnreachable {
            file: file.display().to_string(),
            seq: generation,
            bytes: *bytes,
            tail_hash: tail_hash.clone(),
            reason,
        });
    }
    Ok(checkpoints.len())
}

/// What [`verify_one_file`] read.
struct FileWalk {
    /// Terminator `entry_hash` of a sealed archive.
    terminator: Option<String>,
    /// Data lines.
    records: u64,
    /// The `entry_hash` of the line ending (newline included) at each
    /// offset a checkpoint names, when one does. External audit EVD-017
    /// (lab PR 190): only those offsets are kept — every line's was, so the
    /// memory of a verification grew with the file.
    line_ends: std::collections::HashMap<u64, String>,
    /// Bytes read (0 for a missing file).
    len: u64,
    /// External audit EVD-007/EVD-008: lines in the old format, and those of
    /// them not in canonical form.
    legacy_lines: u64,
    non_canonical_legacy: u64,
}

/// Verify one file's chain from `expected_prev`: its terminator hash if
/// sealed, its data record count, and the lines ending where the manifest
/// checkpoints `checkpoints` (end offset, hash) say a line ends.
/// `archive_seq` is `Some` for sealed archives (asserts the terminator's
/// `this_seq`).
///
/// External audit EVD-017 (lab PR 190): one line in memory at a time
/// ([`crate::verify_lines`]): a line over the cap or not UTF-8 is
/// [`LogSetError::Malformed`], never read whole.
fn verify_one_file<P: Serialize + DeserializeOwned + ChainPayload>(
    path: &Path,
    expected_prev: &str,
    pubkey: &VerifyingKey,
    archive_seq: Option<u64>,
    checkpoints: &[(u64, String)],
    seen_v3: &mut bool,
) -> Result<FileWalk, LogSetError> {
    let file = path.display().to_string();
    let f = match OpenOptions::new().read(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && archive_seq.is_none() => {
            // A never-created active file (fresh seq-0 deploy, or the crash
            // window between rename and create) is an empty chain; the
            // caller has already ruled out a deleted one.
            return Ok(FileWalk {
                terminator: None,
                records: 0,
                line_ends: std::collections::HashMap::new(),
                len: 0,
                legacy_lines: 0,
                non_canonical_legacy: 0,
            });
        }
        Err(e) => {
            return Err(LogSetError::Malformed {
                file,
                idx: 0,
                reason: e.to_string(),
            });
        }
    };

    let wanted: std::collections::HashSet<u64> = checkpoints.iter().map(|(b, _)| *b).collect();
    let mut expected = expected_prev.to_string();
    let mut records = 0u64;
    let mut term_hash = None;
    let mut line_ends = std::collections::HashMap::new();
    let mut legacy_lines = 0u64;
    let mut non_canonical_legacy = 0u64;
    let mut reader = crate::verify_lines::VerifyLines::new(BufReader::new(f));
    let mut lines_read = 0usize;
    loop {
        let read = reader.next_line().map_err(|e| LogSetError::Malformed {
            file: file.clone(),
            idx: lines_read,
            reason: e.to_string(),
        })?;
        let Some(raw) = read else {
            break;
        };
        // 0-based line index, empty lines counted (as before).
        let idx = lines_read;
        lines_read += 1;
        let (end, newline) = (raw.end, raw.newline);
        let line = match raw.text() {
            Ok(l) => l.to_string(),
            Err(reason) => return Err(LogSetError::Malformed { file, idx, reason }),
        };
        if line.is_empty() {
            continue;
        }
        // Lot 298 (external bug hunt, BUG29): a sealed file ends at its
        // terminator. Genuine lines after it (replayed from the next file,
        // which roots at that terminator) chained and were counted twice.
        if term_hash.is_some() {
            return Err(LogSetError::LineAfterTerminator { file, idx });
        }
        let (ok, kind) =
            verify_active_line::<P>(line.as_bytes(), pubkey).map_err(|f| f.at(&file, idx))?;
        // An archive's terminator must name the archive.
        if let (Some(seq), ActiveLine::Terminator(rotate)) = (archive_seq, &kind) {
            if rotate.this_seq != seq {
                return Err(LogSetError::TerminatorSeqMismatch {
                    seq,
                    got: rotate.this_seq,
                });
            }
        }
        track_format(&ok, seen_v3, &file, idx)?;
        if ok.pre_image == PreImage::Legacy {
            legacy_lines += 1;
            non_canonical_legacy += u64::from(ok.non_canonical_legacy);
        }
        match kind {
            ActiveLine::Terminator(_) => term_hash = Some(ok.entry_hash.clone()),
            ActiveLine::Data => records += 1,
        }
        if ok.prev_hash != expected {
            return Err(LogSetError::PrevHashMismatch {
                file,
                idx,
                got: ok.prev_hash,
                expected,
            });
        }
        if newline && wanted.contains(&end) {
            line_ends.insert(end, ok.entry_hash.clone());
        }
        expected = ok.entry_hash;
    }
    Ok(FileWalk {
        terminator: term_hash,
        records,
        line_ends,
        len: reader.offset(),
        legacy_lines,
        non_canonical_legacy,
    })
}

/// First line's `prev_hash` of a file. Test-only: the verifier roots the
/// earliest retained archive on the manifest's attested terminator hash
/// (not the file's own claim), so this helper is used only to assert the
/// meta-chain boundary link in tests.
#[cfg(test)]
fn first_line_prev_hash(path: &Path) -> Result<String> {
    let f = OpenOptions::new().read(true).open(path)?;
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(&line)?;
        return v
            .get("prev_hash")
            .and_then(|h| h.as_str())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("first line missing prev_hash"));
    }
    Err(anyhow!("{} is empty", path.display()))
}

/// Verify the manifest's OWN chain + signatures (so a tampered or forged
/// manifest can't fabricate eviction records), and return a map of each
/// `Evicted` seq → its attested terminator hash. The evicted-prefix
/// branch of [`verify_log_set`] roots the earliest retained archive on
/// these attested hashes, so this verification is load-bearing, not
/// informational.
fn verify_manifest(
    active_path: &Path,
    kind: &str,
    pubkey: &VerifyingKey,
) -> Result<ManifestFacts, LogSetError> {
    let path = manifest_path_for(active_path);
    let file = path.display().to_string();
    let mut facts = ManifestFacts::default();
    let f = match OpenOptions::new().read(true).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(facts),
        Err(e) => {
            return Err(LogSetError::Malformed {
                file,
                idx: 0,
                reason: e.to_string(),
            });
        }
    };
    let mut expected = GENESIS_PREV_HASH.to_string();
    // External audit EVD-008: the manifest's own format history.
    let mut seen_v3 = false;
    // External audit EVD-017 (lab PR 190): one bounded line at a time.
    let mut reader = crate::verify_lines::VerifyLines::new(BufReader::new(f));
    let mut lines_read = 0usize;
    loop {
        let raw = reader.next_line().map_err(|e| LogSetError::Malformed {
            file: file.clone(),
            idx: lines_read,
            reason: e.to_string(),
        })?;
        let Some(raw) = raw else {
            break;
        };
        let idx = lines_read;
        lines_read += 1;
        let line = raw.text().map_err(|reason| LogSetError::Malformed {
            file: file.clone(),
            idx,
            reason,
        })?;
        if line.is_empty() {
            continue;
        }
        let (ok, entry) =
            verify_manifest_line(line.as_bytes(), kind, pubkey).map_err(|f| f.at(&file, idx))?;
        track_format(&ok, &mut seen_v3, &file, idx)?;
        if ok.pre_image == PreImage::Legacy {
            facts.legacy_lines += 1;
            facts.non_canonical_legacy += u64::from(ok.non_canonical_legacy);
        }
        if ok.prev_hash != expected {
            return Err(LogSetError::PrevHashMismatch {
                file,
                idx,
                got: ok.prev_hash,
                expected,
            });
        }
        expected = ok.entry_hash;
        match entry.manifest.event {
            ManifestEvent::Evicted {
                seq,
                terminator_hash,
            } => {
                facts.evicted.insert(seq, terminator_hash);
            }
            ManifestEvent::Rotated { seq, .. } => {
                facts.rotated.insert(seq);
            }
            ManifestEvent::ActiveCheckpoint {
                seq,
                bytes,
                tail_hash,
            } => facts.checkpoints.push((seq, bytes, tail_hash)),
            _ => {}
        }
    }
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_host::testing::{PortableHost, TestKey};
    use tempfile::TempDir;

    #[test]
    fn cap_from_env_clamps_below_floor_and_keeps_bad_values_at_default() {
        let d = 16 * 1024 * 1024;
        assert_eq!(cap_from_value("X", None, d), d);
        assert_eq!(cap_from_value("X", Some("1"), d), MIN_ENV_CAP_BYTES);
        assert_eq!(cap_from_value("X", Some("16384"), d), MIN_ENV_CAP_BYTES);
        assert_eq!(cap_from_value("X", Some("1MiB"), d), d);
        assert_eq!(cap_from_value("X", Some(""), d), d);
        assert_eq!(cap_from_value("X", Some(" 2097152 "), d), 2 * 1024 * 1024);
        assert_eq!(cap_from_value("X", Some("67108864"), d), 64 * 1024 * 1024);
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct TestPayload {
        ts: String,
        seq: u64,
        data: String,
    }

    impl ChainPayload for TestPayload {
        const KIND: &'static str = "test_payload";
    }

    fn key() -> TestKey {
        // Deterministic-enough for tests: bootstrap a fresh key in a tmp.
        let dir = TempDir::new().unwrap();
        TestKey::load_or_bootstrap(&dir.path().join("k")).unwrap()
    }

    fn cfg(cap: u64, archives: usize) -> RotationConfig {
        RotationConfig {
            size_cap_bytes: cap,
            max_archives: archives,
            file_mode: 0o600,
        }
    }

    fn payload(i: u64) -> TestPayload {
        TestPayload {
            ts: format!("2026-05-30T00:00:{i:02}.000000Z"),
            seq: i,
            data: format!("record-number-{i}-with-some-bulk-to-grow-the-file"),
        }
    }

    /// External audit NET-019: deferred lines are written but not fsynced
    /// until `sync` (or a durable append, or a rotation's terminator);
    /// the chain verifies across a rotation of deferred lines.
    #[test]
    fn deferred_lines_wait_for_one_sync_and_verify() {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("log.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(4096, 64),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..10 {
            log.append_deferred(payload(i)).unwrap();
        }
        assert_eq!(log.fsyncs(), 0);
        assert!(log.has_unsynced());
        assert_eq!(data_lines(&active), 10, "written before the fsync");
        log.sync().unwrap();
        assert_eq!(log.fsyncs(), 1);
        assert!(!log.has_unsynced());
        log.sync().unwrap();
        assert_eq!(log.fsyncs(), 1, "nothing to sync");
        // Past the cap: the terminator's fsync covers the sealed file.
        for i in 10..200 {
            log.append_deferred(payload(i)).unwrap();
        }
        let rotations = list_archive_seqs(&active).unwrap().len() as u64;
        assert!(rotations > 1, "rotated");
        // One fsync per terminator, none per line.
        assert_eq!(log.fsyncs(), 1 + rotations);
        log.sync().unwrap();
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(report.total_records, 200);
    }

    /// External audit NN-AUD-292 (FIMP-013): the rotating logs' data lines,
    /// terminators and manifest lines verify strictly with the agent's key
    /// (the full verifier and the line check of a recovery). The same set
    /// with every signature replaced by a small-order one, under a
    /// small-order key, verified with the lax `verify`; it is refused now.
    #[test]
    fn rotating_logs_are_verified_strictly() {
        use crate::chain_anchor::small_order;
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(2000, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..40 {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        assert!(!list_archive_seqs(&active).unwrap().is_empty(), "rotated");
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(report.total_records, 40);
        let text = std::fs::read_to_string(&active).unwrap();
        let line = text.lines().next().unwrap();
        assert!(line_is_genuine::<TestPayload>(line.as_bytes(), &pk));

        let first: ChainLine<TestPayload> = serde_json::from_str(line).unwrap();
        small_order::assert_premise(&hex::decode(&first.entry_hash).unwrap());
        let forged = small_order::forge(line);
        assert!(!line_is_genuine::<TestPayload>(
            forged.as_bytes(),
            &small_order::key()
        ));
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            let body = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, small_order::forge(&body)).unwrap();
        }
        assert!(matches!(
            verify_log_set::<TestPayload>(&active, &small_order::key()),
            Err(LogSetError::SignatureInvalid { .. })
        ));
    }

    /// REAL rotation: a small byte cap makes a handful of appends spill
    /// into archives; the sealed-old file + the new file verify
    /// end-to-end ACROSS the boundary (terminator hash == new file's
    /// first prev_hash, carried by the verifier).
    #[test]
    fn real_rotation_seals_and_meta_chains_across_the_boundary() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(2000, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();

        for i in 0..40 {
            log.append(payload(i)).unwrap();
        }

        // Rotation actually happened (real byte threshold, not a mock).
        let seqs = list_archive_seqs(&active).unwrap();
        assert!(
            !seqs.is_empty(),
            "300-byte cap over 40 records must have rotated"
        );
        assert_eq!(seqs, (1..=seqs.len() as u64).collect::<Vec<_>>());

        // The whole set verifies end-to-end across every terminator
        // boundary — this is the meta-chain guarantee.
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(report.earliest_retained_seq, 1);
        assert_eq!(report.archives_verified, seqs.len());
        assert_eq!(report.total_records, 40);

        // Concretely assert the boundary link: archive seq-1's terminator
        // hash == the first line prev_hash of seq-2 (or the active file).
        let term1 = read_terminator_hash::<StdHost>(&archive_path(&active, 1)).unwrap();
        let next = if seqs.contains(&2) {
            first_line_prev_hash(&archive_path(&active, 2)).unwrap()
        } else {
            first_line_prev_hash(&active).unwrap()
        };
        assert_eq!(term1, next, "meta-chain boundary must link seq1 → seq2");
    }

    /// Retention evicts the oldest archive and the multi-file verifier
    /// accepts the gap as EVICTION (manifest-corroborated), not tamper.
    #[test]
    fn retention_evicts_oldest_and_verifier_reports_eviction_not_tamper() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(300, 2),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();

        for i in 0..80 {
            log.append(payload(i)).unwrap();
        }

        let seqs = list_archive_seqs(&active).unwrap();
        assert!(seqs.len() <= 2, "max_archives=2 must cap retained archives");
        let earliest = *seqs.first().unwrap();
        assert!(earliest > 1, "oldest archives must have been evicted");

        // Verifier accepts the evicted prefix (manifest attests it) and
        // reports the earliest retained seq.
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(report.earliest_retained_seq, earliest);
        assert_eq!(report.archives_verified, seqs.len());
    }

    /// Tampering an archived data line still breaks verification.
    #[test]
    fn tampered_archive_fails_verification() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(2000, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..40 {
            log.append(payload(i)).unwrap();
        }
        assert!(verify_log_set::<TestPayload>(&active, &pk).is_ok());

        // Flip one byte of a record's payload in archive seq-1.
        let arch = archive_path(&active, 1);
        let contents = fs::read_to_string(&arch).unwrap();
        let tampered = contents.replacen("record-number-0", "record-number-X", 1);
        assert_ne!(contents, tampered, "test must actually mutate a line");
        fs::write(&arch, tampered).unwrap();

        let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert!(
            matches!(
                err,
                LogSetError::EntryHashMismatch { .. } | LogSetError::PrevHashMismatch { .. }
            ),
            "a tampered archive line must fail verification, got {err:?}"
        );
    }

    /// Deleting a retained archive WITHOUT a manifest eviction record is
    /// caught (sequence gap or uncorroborated eviction) — wholesale file
    /// removal is no longer a clean escape.
    #[test]
    fn deleting_a_retained_archive_is_detected() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(2000, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..40 {
            log.append(payload(i)).unwrap();
        }
        let seqs = list_archive_seqs(&active).unwrap();
        assert!(seqs.len() >= 3, "need a middle archive to delete");
        // Delete a MIDDLE archive (not the oldest) → a real sequence gap.
        let victim = seqs[1];
        fs::remove_file(archive_path(&active, victim)).unwrap();

        assert!(
            verify_log_set::<TestPayload>(&active, &pk).is_err(),
            "a deleted middle archive must break verification"
        );
    }

    /// Reopening continues the chain across a process restart: the tail
    /// survives close/open and the next append meta-chains correctly, so
    /// the full set (across the seam) verifies under the one key.
    #[test]
    fn reopen_continues_the_chain() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kpath = dir.path().join("agent.sig.key");
        // Bootstrap + persist the key once; pk is its pubkey. Every
        // session reloads the SAME key from kpath.
        let pk = TestKey::load_or_bootstrap(&kpath).unwrap().verifying_key();

        for round in [0u64, 25] {
            let k = TestKey::load_or_bootstrap(&kpath).unwrap();
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                k,
                cfg(2000, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            for i in round..round + 25 {
                log.append(payload(i)).unwrap();
            }
        }

        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(report.total_records, 50);
    }

    /// Eviction PAST the genesis file: a tight cap+retention drops seq 1
    /// (the ONLY genesis-rooted archive), so the earliest retained file is
    /// rooted on the SIGNED manifest's attested terminator hash of its
    /// evicted predecessor — the path the plain retention test doesn't
    /// isolate. A valid such set verifies.
    #[test]
    fn evict_past_genesis_verifies_via_manifest_attested_prev() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(2000, 2),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..60 {
            log.append(payload(i)).unwrap();
        }
        let earliest = *list_archive_seqs(&active).unwrap().first().unwrap();
        assert!(
            earliest > 1,
            "seq 1 (the genesis-rooted file) must be evicted"
        );
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(report.earliest_retained_seq, earliest);
    }

    /// Review 81: the sealed files of a log are its retained archives and
    /// its manifest — what the agent registers at start.
    #[test]
    fn sealed_files_are_the_archives_and_the_manifest() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        assert!(sealed_files(&active).is_empty());
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key(),
            cfg(2000, 2),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..60 {
            log.append(payload(i)).unwrap();
        }
        let sealed = sealed_files(&active);
        let archives: Vec<PathBuf> = list_archive_seqs(&active)
            .unwrap()
            .into_iter()
            .map(|seq| archive_path(&active, seq))
            .collect();
        assert_eq!(archives.len(), 2);
        assert_eq!(sealed.len(), 3);
        assert!(archives.iter().all(|a| sealed.contains(a)));
        assert!(sealed.contains(&manifest_path_for(&active)));
        assert!(!sealed.contains(&active));
    }

    /// Review 80: every archive the retention evicts is released from the
    /// protection before it is removed (while it still exists), and only
    /// those: the retained archives and the active file keep theirs.
    #[test]
    fn eviction_releases_each_archive_before_removing_it() {
        #[derive(Default)]
        struct Recorder {
            released: std::sync::Mutex<Vec<(PathBuf, bool)>>,
        }
        impl ProtectionManager for Recorder {
            fn with_mutable_dir(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
                f()
            }
            fn register_active(&self, _path: &Path) -> Result<()> {
                Ok(())
            }
            fn release(&self, path: &Path) -> Result<()> {
                self.released
                    .lock()
                    .unwrap()
                    .push((path.to_path_buf(), path.exists()));
                Ok(())
            }
        }
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let rec = std::sync::Arc::new(Recorder::default());
        let mut log =
            RotatingChainLog::<TestPayload, _>::open(&active, key(), cfg(2000, 2), rec.clone())
                .unwrap();
        for i in 0..60 {
            log.append(payload(i)).unwrap();
        }
        let retained = list_archive_seqs(&active).unwrap();
        let released = rec.released.lock().unwrap().clone();
        assert!(!released.is_empty(), "the retention evicted archives");
        for (path, existed) in &released {
            assert!(existed, "{} released after its removal", path.display());
            assert!(!path.exists(), "{} released but kept", path.display());
            assert!(
                retained
                    .iter()
                    .all(|&seq| archive_path(&active, seq) != *path)
            );
        }
        assert_eq!(
            released.len() + retained.len(),
            retained.last().copied().unwrap() as usize
        );
    }

    /// The evicted-prefix trust rests entirely on the manifest, so a
    /// tampered manifest MUST break verification — proving the manifest's
    /// own chain is VERIFIED before its attestations are trusted (not just
    /// read). Without eviction-past-genesis the manifest isn't consulted,
    /// so use the same tight cap+retention as above.
    #[test]
    fn tampered_manifest_breaks_verification() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(2000, 2),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..60 {
            log.append(payload(i)).unwrap();
        }
        assert!(verify_log_set::<TestPayload>(&active, &pk).is_ok());

        // Corrupt the first attested terminator_hash in the manifest.
        let mpath = manifest_path_for(&active);
        let contents = fs::read_to_string(&mpath).unwrap();
        let tampered = contents.replacen("\"terminator_hash\":\"", "\"terminator_hash\":\"0", 1);
        assert_ne!(contents, tampered, "test must actually mutate the manifest");
        fs::write(&mpath, tampered).unwrap();

        assert!(
            verify_log_set::<TestPayload>(&active, &pk).is_err(),
            "a tampered manifest must fail the evicted-prefix verification"
        );
    }

    /// A payload that carries a reserved top-level key (`rotate`) is
    /// rejected at write time — the data-vs-control discriminator is
    /// GUARANTEED, not assumed. Runs on every append, so an `Option`
    /// reserved field that is `None`-then-`Some` can't slip through.
    #[test]
    fn reserved_payload_key_is_rejected() {
        #[derive(Debug, Serialize, Deserialize)]
        struct Evil {
            rotate: u32,
            ts: String,
        }
        impl ChainPayload for Evil {
            const KIND: &'static str = "test_evil";
        }
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("evil.jsonl");
        let k = key();
        let mut log = RotatingChainLog::<Evil, _>::open(
            &active,
            k,
            cfg(2000, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        let err = log
            .append(Evil {
                rotate: 1,
                ts: "x".into(),
            })
            .unwrap_err();
        assert!(
            err.to_string().contains("reserved top-level key"),
            "a payload with a `rotate` field must be rejected, got: {err}"
        );
        // And nothing was written.
        assert!(!active.exists(), "rejected append must not create the file");
    }

    // ── BUG-026 boot-hang fix: O(1) open + torn-tail recovery ───────────

    /// Same key across "restarts" so a continued chain verifies under one
    /// pubkey (a fixed path → `load_or_bootstrap` reloads the same key).
    fn key_at(path: &Path) -> TestKey {
        TestKey::load_or_bootstrap(path).unwrap()
    }

    /// Append a REAL legacy-v1 data line (no `fmt_ver` on the wire), signed
    /// exactly as the pre-BUG-026 writer did; returns its `entry_hash` so
    /// the caller can chain the next line. Same byte-compat invariant as
    /// `drain::bug026_legacy_v1_drift_line_still_verifies`.
    fn append_v1(path: &Path, p: TestPayload, k: &TestKey, prev_hash: &str) -> String {
        // v1: `fmt_ver` omitted on the wire (skip_serializing_if), untagged
        // pre-image.
        let line = ChainLine::sealed_as(p, None, k, prev_hash).unwrap();
        append_and_fsync::<PortableHost>(path, &to_jsonl(&line).unwrap(), 0o600).unwrap();
        line.entry_hash
    }

    /// Reopen after a clean shutdown recovers the tail (O(1), no full-file
    /// walk) and the chain continues across the restart boundary.
    #[test]
    fn reopen_recovers_tail_and_continues_chain() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            for i in 0..5 {
                log.append(payload(i)).unwrap();
            }
        } // drop ⇒ simulate a restart
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            log.append(payload(5)).unwrap();
            log.append(payload(6)).unwrap();
        }
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            report.total_records, 7,
            "chain must span the reopen boundary"
        );
    }

    /// A torn final write (SIGKILL mid-append: trailing bytes with no
    /// newline) is discarded + the file truncated on reopen, so the next
    /// append lands cleanly and the whole log still verifies. Without the
    /// repair, the fragment would fuse with the next line into an
    /// unparseable record and fail `verify_log_set`.
    #[test]
    fn torn_trailing_fragment_discarded_and_repaired() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            for i in 0..4 {
                log.append(payload(i)).unwrap();
            }
        }
        let clean_len = fs::metadata(&active).unwrap().len();
        // Simulate a torn append: a partial line with NO terminating '\n'.
        {
            let mut f = OpenOptions::new().append(true).open(&active).unwrap();
            f.write_all(b"{\"ts\":\"2026-05-30T00:00:99.000000Z\",\"seq\":99,\"dat")
                .unwrap();
            f.sync_all().unwrap();
        }
        assert!(fs::metadata(&active).unwrap().len() > clean_len);
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            log.append(payload(4)).unwrap();
        }
        // Repair must have truncated the fragment before the new append.
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            report.total_records, 5,
            "4 clean + 1 post-repair, fragment dropped"
        );
    }

    /// A newline-terminated-but-unparseable final line is also discarded on
    /// reopen (recover the tail from the last line that *parses*).
    #[test]
    fn corrupt_newline_terminated_tail_discarded_on_reopen() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            for i in 0..4 {
                log.append(payload(i)).unwrap();
            }
        }
        {
            let mut f = OpenOptions::new().append(true).open(&active).unwrap();
            f.write_all(b"this is not valid json at all\n").unwrap();
            f.sync_all().unwrap();
        }
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            log.append(payload(4)).unwrap();
        }
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            report.total_records, 5,
            "corrupt trailing line must be dropped"
        );
    }

    /// THE legacy-migration case (BUG-026): a pre-existing **v1** active
    /// file already larger than the rotation cap must rotate on its FIRST
    /// append — proving (a) the guard keys on `active_bytes`, not the
    /// now-dropped record count, and (b) the v1→v2 terminator/meta-chain
    /// contract: the sealed v1 archive + v2 terminator + fresh active all
    /// verify end-to-end. (O(1) open is what clears the boot hang; this
    /// confirms "let the first append rotate the legacy file" is sound, so
    /// no separate seal-in-open migration is needed.)
    #[test]
    fn legacy_v1_over_cap_rotates_on_first_append_and_verifies() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        // Hand-write 5 chained v1 lines from GENESIS (the legacy on-disk log).
        {
            let kv = key_at(&kp);
            let mut prev = GENESIS_PREV_HASH.to_string();
            for i in 0..5 {
                prev = append_v1(&active, payload(i), &kv, &prev);
            }
        }
        let v1_len = fs::metadata(&active).unwrap().len();
        assert!(
            v1_len > 64,
            "the legacy file must exceed the tiny cap below"
        );
        // Reopen with a cap SMALLER than the existing file ⇒ over-cap at open.
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(64, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            log.append(payload(99)).unwrap(); // first append → must rotate
        }
        assert_eq!(
            list_archive_seqs(&active).unwrap(),
            vec![1],
            "over-cap legacy-v1 file must seal to archive seq-1 on first append"
        );
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            report.total_records, 6,
            "5 legacy-v1 + 1 new-v2 verify across the v1→v2 rotation boundary"
        );
    }

    /// A torn-tail repair is ATTESTED in the signed manifest meta-chain (not
    /// a silent truncation of a tamper-evident log): the manifest gains a
    /// `torn_tail_repaired` event carrying the discarded fragment's hash, and
    /// the surviving data still verifies.
    #[test]
    fn torn_tail_repair_is_attested_in_manifest() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
        }
        // Tear the tail: a partial line with no terminating newline.
        let fragment: &[u8] = b"{\"ts\":\"2026-05-30T00:00:09.000000Z\",\"seq\":9,\"dat";
        {
            let mut f = OpenOptions::new().append(true).open(&active).unwrap();
            f.write_all(fragment).unwrap();
            f.sync_all().unwrap();
        }
        // Reopen → repair + attest.
        {
            let _ = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
        }
        let manifest = fs::read_to_string(manifest_path_for(&active)).unwrap();
        assert!(
            manifest.contains("torn_tail_repaired"),
            "the truncation must be attested in the manifest, got: {manifest}"
        );
        assert!(
            manifest.contains(&sha256_hex(fragment)),
            "the attestation must record the discarded fragment's hash"
        );
        // The 3 intact records still verify; the fragment was dropped.
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(report.total_records, 3);
    }

    // ── BUG-030: rotation failure-atomicity under the +i state dir ──────

    /// THE failure-injection test that proves bug 2 dead. A rotation whose
    /// MANIFEST write fails (injected by making the manifest path a directory,
    /// so the create/open fails AFTER rename + fresh-active succeed — the same
    /// shape as the `+i`-dir EPERM on the manifest create) must NOT lose sealed
    /// data and must NOT re-rotate into the same seq. On the buggy code the
    /// first such append errored and the next re-rotation renamed the empty
    /// active over the sealed archive → total data loss; the happy path never
    /// exercises this.
    #[test]
    fn rotation_survives_manifest_failure_without_data_loss() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key_at(&kp),
            cfg(2000, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        // One append first, so `open` saw a normal (absent) manifest; THEN
        // make the manifest path a DIRECTORY so every subsequent
        // manifest_append (a create) fails — the same shape as the +i EPERM.
        // (Lot 296: the open created it, empty; removed first.)
        log.append(payload(0)).unwrap();
        std::fs::remove_file(manifest_path_for(&active)).unwrap();
        std::fs::create_dir_all(manifest_path_for(&active)).unwrap();
        // Many rotations, each with a failing manifest_append — none may error.
        for i in 1..40 {
            log.append(payload(i)).unwrap_or_else(|e| {
                panic!("append {i} must succeed despite manifest failure: {e:#}")
            });
        }
        // Archives are distinct + contiguous — no seq reuse, no overwrite.
        let seqs = list_archive_seqs(&active).unwrap();
        assert!(
            seqs.len() >= 2,
            "~300 B payloads over a 2 KiB cap must rotate ≥2×"
        );
        assert_eq!(
            seqs,
            (1..=seqs.len() as u64).collect::<Vec<_>>(),
            "seqs must be contiguous — a re-rotation overwriting an archive would skip/reuse"
        );
        // Every signed record survives across the archives + active. The
        // verifier reads the manifest (NN-AUD-109) and refuses one that is
        // not a file, so the set is checked as the operator would after
        // clearing the obstruction.
        assert!(verify_log_set::<TestPayload>(&active, &pk).is_err());
        std::fs::remove_dir(manifest_path_for(&active)).unwrap();
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            report.total_records, 40,
            "no signed records lost despite manifest failures"
        );
    }

    /// Partial-rotation recovery (point #5): a crash AFTER the seal but BEFORE
    /// the rename leaves an active ending in a terminator with no archive.
    /// `open` must detect it and complete the rotation (archive seq-1 + fresh
    /// active), and the set must verify across the recovered boundary.
    #[test]
    fn interrupted_rotation_recovers_cleanly_on_open() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let tail = {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
            log.last_hash().to_string()
        };
        // Crash after seal, before rename: append a terminator chained off the
        // data tail; leave NO archive.
        let k = key_at(&kp);
        let term = TerminatorLine::sealed(
            RotateTerminator {
                fmt_ver: CHAINLOG_FMT_V3,
                this_seq: 1,
                next_seq: 2,
                record_count: 3,
                bytes: 0,
            },
            &k,
            &tail,
            TestPayload::KIND,
            &SystemClock,
        )
        .unwrap();
        append_and_fsync::<PortableHost>(&active, &to_jsonl(&term).unwrap(), 0o600).unwrap();
        assert!(
            list_archive_seqs(&active).unwrap().is_empty(),
            "pre-recovery: sealed active, no archive yet"
        );
        // Reopen → open() sees the sealed active → complete_interrupted_rotation.
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            log.append(payload(99)).unwrap();
        }
        assert_eq!(
            list_archive_seqs(&active).unwrap(),
            vec![1],
            "interrupted rotation completed on open → seq-1 archived"
        );
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            report.total_records, 4,
            "3 sealed + 1 post-recovery verify across the boundary"
        );
    }

    /// Partial-rotation recovery, CASE 2 (point #5): a crash AFTER the rename
    /// but BEFORE the fresh active is created — archive present, active ABSENT,
    /// with NO data loss (the rename already put everything in the archive).
    /// `open` must chain the lazily-recreated active off the prior archive's
    /// terminator, NOT re-root at genesis or re-rotate. (Reaches the empty-
    /// active state via the interrupted-rotation path, then removes it.)
    #[test]
    fn post_rename_crash_recovers_with_active_absent() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let tail = {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
            log.last_hash().to_string()
        };
        let k = key_at(&kp);
        let term = TerminatorLine::sealed(
            RotateTerminator {
                fmt_ver: CHAINLOG_FMT_V3,
                this_seq: 1,
                next_seq: 2,
                record_count: 3,
                bytes: 0,
            },
            &k,
            &tail,
            TestPayload::KIND,
            &SystemClock,
        )
        .unwrap();
        append_and_fsync::<PortableHost>(&active, &to_jsonl(&term).unwrap(), 0o600).unwrap();
        // open #1 completes the interrupted rotation → archive seq-1 + EMPTY active.
        drop(
            RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap(),
        );
        assert_eq!(list_archive_seqs(&active).unwrap(), vec![1]);
        // Model case 2: the fresh active was never (re)created — remove the
        // empty active (loses no data; everything is in seq-1).
        std::fs::remove_file(&active).unwrap();
        // open #2 must recover: active absent → chain off seq-1's terminator.
        {
            let mut log = RotatingChainLog::<TestPayload, _>::open(
                &active,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            log.append(payload(99)).unwrap();
        }
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            report.total_records, 4,
            "3 archived + 1 recovered off the prior terminator"
        );
    }

    // ── repair_torn_tail (external audit EVD-005, NET-003, DEC-006) ──

    fn parses(l: &[u8]) -> bool {
        serde_json::from_slice::<serde_json::Value>(l).is_ok()
    }

    #[test]
    fn a_torn_last_write_is_cut_off_and_fingerprinted() {
        let dir = tempfile::TempDir::new().unwrap();
        let p = dir.path().join("x.jsonl");
        fs::write(&p, "{\"a\":1}\n{\"a\":2}\n{\"a\":3, \"tr").unwrap();
        let r = repair_torn_tail::<PortableHost>(&p, parses)
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                r,
                TailRepair::Truncated {
                    dropped_len: 11,
                    ..
                }
            ),
            "{r:?}"
        );
        assert_eq!(fs::read_to_string(&p).unwrap(), "{\"a\":1}\n{\"a\":2}\n");
        // clean now
        assert_eq!(repair_torn_tail::<PortableHost>(&p, parses).unwrap(), None);
    }

    #[test]
    fn a_complete_last_line_only_gets_its_newline() {
        let dir = tempfile::TempDir::new().unwrap();
        let p = dir.path().join("x.jsonl");
        fs::write(&p, "{\"a\":1}\n{\"a\":2}").unwrap();
        assert_eq!(
            repair_torn_tail::<PortableHost>(&p, parses).unwrap(),
            Some(TailRepair::Terminated)
        );
        assert_eq!(fs::read_to_string(&p).unwrap(), "{\"a\":1}\n{\"a\":2}\n");
    }

    #[test]
    fn corruption_before_the_end_and_a_lone_fragment_are_left_alone() {
        let dir = tempfile::TempDir::new().unwrap();
        // a complete bad line mid-file is not a torn write: untouched
        let p = dir.path().join("mid.jsonl");
        fs::write(&p, "{\"a\":1}\ngarbage\n{\"a\":3}\n").unwrap();
        assert_eq!(repair_torn_tail::<PortableHost>(&p, parses).unwrap(), None);
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            "{\"a\":1}\ngarbage\n{\"a\":3}\n"
        );
        // nothing complete would remain: refused, untouched
        let q = dir.path().join("lone.jsonl");
        fs::write(&q, "{\"a\":1, \"tor").unwrap();
        assert!(repair_torn_tail::<PortableHost>(&q, parses).is_err());
        assert_eq!(fs::read_to_string(&q).unwrap(), "{\"a\":1, \"tor");
        // missing and empty files: nothing to do
        assert_eq!(
            repair_torn_tail::<PortableHost>(&dir.path().join("none"), parses).unwrap(),
            None
        );
        let e = dir.path().join("empty");
        fs::write(&e, "").unwrap();
        assert_eq!(repair_torn_tail::<PortableHost>(&e, parses).unwrap(), None);
    }

    // ── External audit NN-AUD-110 / NN-AUD-115 ──

    fn open_log(active: &Path, kp: &Path, cap: u64) -> RotatingChainLog<TestPayload, TestKey> {
        open_log_with(active, kp, cap, std::sync::Arc::new(NoProtection))
    }

    fn open_log_with(
        active: &Path,
        kp: &Path,
        cap: u64,
        prot: std::sync::Arc<dyn ProtectionManager>,
    ) -> RotatingChainLog<TestPayload, TestKey> {
        RotatingChainLog::<TestPayload, _>::open(active, key_at(kp), cfg(cap, 50), prot).unwrap()
    }

    fn append_raw(path: &Path, bytes: &[u8]) {
        let mut f = OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
    }

    fn manifest_events(active: &Path) -> Vec<ManifestEvent> {
        fs::read_to_string(manifest_path_for(active))
            .unwrap_or_default()
            .lines()
            .map(|l| {
                serde_json::from_str::<ManifestLine>(l)
                    .unwrap()
                    .manifest
                    .event
            })
            .collect()
    }

    fn data_lines(path: &Path) -> usize {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|l| !l.contains("\"rotate\""))
            .count()
    }

    /// External audit NN-AUD-110: a one-line forged tail with a non-hex
    /// `entry_hash` and a bare `rotate` key used to trigger a spurious
    /// rotation and then fail every append (`prev_hash not hex`).
    #[test]
    fn a_non_hex_forged_tail_is_cut_and_attested() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        {
            let mut log = open_log(&active, &kp, 1 << 30);
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
        }
        let forged = b"{\"rotate\":{},\"entry_hash\":\"b\"}\n";
        append_raw(&active, forged);
        let mut log = open_log(&active, &kp, 1 << 30);
        log.append(payload(3)).expect("appends must keep working");
        drop(log);
        assert!(
            list_archive_seqs(&active).unwrap().is_empty(),
            "no spurious rotation"
        );
        assert!(manifest_events(&active).iter().any(|e| matches!(e,
            ManifestEvent::TornTailRepaired { role, dropped_sha256, .. }
                if role == "active" && *dropped_sha256 == sha256_hex(forged))));
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(report.total_records, 4);
    }

    /// External audit NN-AUD-110: `sealed` needs a terminator that decodes
    /// and verifies, not the mere presence of a `rotate` key.
    #[test]
    fn a_rotate_key_on_a_non_terminator_does_not_rotate() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        {
            let mut log = open_log(&active, &kp, 1 << 30);
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
        }
        let forged = format!(
            "{{\"rotate\":{{\"seq\":1}},\"prev_hash\":\"a\",\"entry_hash\":\"{}\",\"agent_sig\":\"c\"}}\n",
            "b".repeat(64)
        );
        append_raw(&active, forged.as_bytes());
        let mut log = open_log(&active, &kp, 1 << 30);
        log.append(payload(3)).unwrap();
        drop(log);
        assert!(
            list_archive_seqs(&active).unwrap().is_empty(),
            "archive count unchanged"
        );
        assert_eq!(
            verify_log_set::<TestPayload>(&active, &pk)
                .unwrap()
                .total_records,
            4
        );
    }

    /// External audit NN-AUD-110: a hash-valid terminator signed by another
    /// key is kept (attested, never cut) but never completes a rotation.
    #[test]
    fn a_terminator_signed_by_another_key_does_not_rotate() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let tail = {
            let mut log = open_log(&active, &kp, 1 << 30);
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
            log.last_hash().to_string()
        };
        let other = key_at(&dir.path().join("other"));
        let term = TerminatorLine::sealed(
            RotateTerminator {
                fmt_ver: CHAINLOG_FMT_V3,
                this_seq: 7,
                next_seq: 8,
                record_count: 3,
                bytes: 0,
            },
            &other,
            &tail,
            TestPayload::KIND,
            &SystemClock,
        )
        .unwrap();
        append_raw(&active, to_jsonl(&term).unwrap().as_bytes());
        let mut log = open_log(&active, &kp, 1 << 30);
        log.append(payload(3)).unwrap();
        drop(log);
        assert!(list_archive_seqs(&active).unwrap().is_empty());
        assert!(manifest_events(&active).iter().any(|e| matches!(e,
            ManifestEvent::TailUnverified { role, entry_hash, .. }
                if role == "active" && *entry_hash == term.entry_hash)));
        assert_eq!(data_lines(&active), 4, "nothing cut");
    }

    /// External audit NN-AUD-110: a forged manifest tail made the torn-tail
    /// attestation fail on `hex::decode`, so `open` failed every boot.
    #[test]
    fn a_forged_manifest_tail_does_not_fail_open() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        {
            let mut log = open_log(&active, &kp, 2000);
            for i in 0..12 {
                log.append(payload(i)).unwrap();
            }
        }
        assert!(!list_archive_seqs(&active).unwrap().is_empty());
        let forged = b"{\"manifest\":{},\"entry_hash\":\"zz\"}\n";
        append_raw(&manifest_path_for(&active), forged);
        let mut log = open_log(&active, &kp, 2000);
        log.append(payload(12)).unwrap();
        drop(log);
        assert!(manifest_events(&active).iter().any(|e| matches!(e,
            ManifestEvent::TornTailRepaired { role, .. } if role == "manifest")));
        verify_manifest(&active, TestPayload::KIND, &pk).expect("manifest chain intact");
        assert_eq!(
            verify_log_set::<TestPayload>(&active, &pk)
                .unwrap()
                .total_records,
            13
        );
    }

    /// External audit NN-AUD-110: chain-shaped lines whose hash does not
    /// recompute are cut and attested, within a bound; a longer run (a
    /// schema or key problem, not a forged tail) is kept and attested, and
    /// no recovery empties a file.
    #[test]
    fn hash_invalid_tail_lines_are_cut_within_a_bound() {
        let forged = |i: u64| {
            format!(
                "{{\"ts\":\"x\",\"seq\":{i},\"data\":\"forged\",\"prev_hash\":\"{z}\",\"entry_hash\":\"{h:064x}\",\"agent_sig\":\"\"}}\n",
                z = "0".repeat(64),
                h = i + 1
            )
        };
        let dir = TempDir::new().unwrap();
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        // A short run is cut.
        let a = dir.path().join("a.jsonl");
        {
            let mut log = open_log(&a, &kp, 1 << 30);
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
        }
        for i in 0..2 {
            append_raw(&a, forged(i).as_bytes());
        }
        open_log(&a, &kp, 1 << 30).append(payload(3)).unwrap();
        assert_eq!(
            verify_log_set::<TestPayload>(&a, &pk)
                .unwrap()
                .total_records,
            4
        );
        // A run past the bound is kept, not cut.
        let b = dir.path().join("b.jsonl");
        {
            let mut log = open_log(&b, &kp, 1 << 30);
            log.append(payload(0)).unwrap();
        }
        for i in 0..=(MAX_TAIL_REJECTS as u64) {
            append_raw(&b, forged(i).as_bytes());
        }
        drop(open_log(&b, &kp, 1 << 30));
        assert_eq!(data_lines(&b), MAX_TAIL_REJECTS + 2);
        assert!(
            manifest_events(&b)
                .iter()
                .any(|e| matches!(e, ManifestEvent::TailUnverified { .. }))
        );
        // A file of nothing but such lines is never emptied.
        let c = dir.path().join("c.jsonl");
        fs::write(&c, forged(0) + &forged(1)).unwrap();
        drop(open_log(&c, &kp, 1 << 30));
        assert_eq!(data_lines(&c), 2);
    }

    /// External audit NN-AUD-110: an interrupted rotation completes into the
    /// slot its verified terminator names (`this_seq`), not `next_seq`.
    #[test]
    fn an_interrupted_rotation_uses_the_terminator_this_seq() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let tail = {
            let mut log = open_log(&active, &kp, 1 << 30);
            log.append(payload(0)).unwrap();
            log.last_hash().to_string()
        };
        let term = TerminatorLine::sealed(
            RotateTerminator {
                fmt_ver: CHAINLOG_FMT_V3,
                this_seq: 3,
                next_seq: 4,
                record_count: 1,
                bytes: 0,
            },
            &key_at(&kp),
            &tail,
            TestPayload::KIND,
            &SystemClock,
        )
        .unwrap();
        append_raw(&active, to_jsonl(&term).unwrap().as_bytes());
        drop(open_log(&active, &kp, 1 << 30));
        assert_eq!(list_archive_seqs(&active).unwrap(), vec![3]);
    }

    /// External audit NN-AUD-115: a foreign file at the archive slot used to
    /// skip the rename and then truncate the sealed active file.
    #[test]
    fn a_foreign_file_at_the_archive_slot_never_truncates_the_active() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let slot = archive_path(&active, 1);
        let mut log = open_log(&active, &kp, 2000);
        fs::write(&slot, b"foreign\n").unwrap();
        let n = 8;
        for i in 0..n {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        assert_eq!(
            fs::read(&slot).unwrap(),
            b"foreign\n",
            "foreign entry untouched"
        );
        let seqs = list_archive_seqs(&active).unwrap();
        assert!(
            seqs.len() >= 2 && seqs[0] == 1,
            "rotated past the slot: {seqs:?}"
        );
        let kept: usize = seqs[1..]
            .iter()
            .map(|&s| data_lines(&archive_path(&active, s)))
            .sum::<usize>()
            + data_lines(&active);
        assert_eq!(kept as u64, n, "every signed record survives");
        // The terminator names the slot the file really became.
        let t: TerminatorLine = serde_json::from_str(
            fs::read_to_string(archive_path(&active, seqs[1]))
                .unwrap()
                .lines()
                .last()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(t.rotate.this_seq, seqs[1]);
        // The foreign archive is still flagged by the verifier.
        let pk = key_at(&kp).verifying_key();
        assert!(verify_log_set::<TestPayload>(&active, &pk).is_err());
    }

    /// External audit NN-AUD-110: a newest archive with no usable
    /// terminator (foreign file, or a forged non-hex hash) used to fail
    /// `open`, or every append, at every boot.
    #[test]
    fn a_newest_archive_without_a_usable_terminator_does_not_block_the_log() {
        let dir = TempDir::new().unwrap();
        let kp = dir.path().join("key");
        for (name, body) in [
            ("a.jsonl", "foreign\n".to_string()),
            (
                "b.jsonl",
                "{\"rotate\":{},\"entry_hash\":\"b\"}\n".to_string(),
            ),
        ] {
            let active = dir.path().join(name);
            fs::write(archive_path(&active, 1), body).unwrap();
            let mut log = open_log(&active, &kp, 1 << 30);
            log.append(payload(0)).expect("appends must keep working");
            drop(log);
            assert!(
                manifest_events(&active)
                    .iter()
                    .any(|e| matches!(e, ManifestEvent::ForeignArchive { seq: 1, .. }))
            );
        }
    }

    /// External audit NN-AUD-115: the slot check is an lstat, and the rename
    /// never replaces: a foreign entry at the slot is not overwritten, even
    /// when it appears after the seal (interrupted rotation completed at
    /// open). R04a (lab PR 241): a regular file here, on the portable host;
    /// the symlink case, on the agent's host, is
    /// `chain_host_linux::tests::a_symlink_at_the_slot_of_an_interrupted_rotation_is_left_alone`.
    #[test]
    fn a_foreign_file_at_the_slot_of_an_interrupted_rotation_is_left_alone() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let tail = {
            let mut log = open_log(&active, &kp, 1 << 30);
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
            log.last_hash().to_string()
        };
        let term = TerminatorLine::sealed(
            RotateTerminator {
                fmt_ver: CHAINLOG_FMT_V3,
                this_seq: 1,
                next_seq: 2,
                record_count: 3,
                bytes: 0,
            },
            &key_at(&kp),
            &tail,
            TestPayload::KIND,
            &SystemClock,
        )
        .unwrap();
        append_raw(&active, to_jsonl(&term).unwrap().as_bytes());
        let slot = archive_path(&active, 1);
        fs::write(&slot, b"foreign").unwrap();
        let mut log = open_log(&active, &kp, 1 << 30);
        log.append(payload(3)).unwrap();
        drop(log);
        assert_eq!(fs::read(&slot).unwrap(), b"foreign");
        let archived = archive_path(&active, 2);
        assert_eq!(data_lines(&archived), 3, "sealed file archived intact");
        assert_eq!(data_lines(&active), 1);
        assert!(manifest_events(&active).iter().any(|e| matches!(e,
            ManifestEvent::ForeignArchive { seq: 1, entry_type, .. } if entry_type == "file")));
    }

    /// External audit NN-AUD-115: the fresh active is created with O_EXCL —
    /// an existing file is not truncated. R04a (lab PR 241): that a symlink
    /// is not followed is the host's open, tested on the agent's
    /// (`chain_host_linux::tests::an_exclusive_create_follows_no_symlink`).
    #[test]
    fn fresh_active_is_created_exclusively() {
        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("existing");
        fs::write(&existing, b"keep").unwrap();
        assert!(create_fresh_active::<PortableHost>(&existing, 0o600).is_err());
        assert_eq!(fs::read(&existing).unwrap(), b"keep");
        let fresh = dir.path().join("fresh");
        create_fresh_active::<PortableHost>(&fresh, 0o600).unwrap();
        assert_eq!(fs::metadata(&fresh).unwrap().len(), 0);
    }

    /// External audit NN-AUD-115: when the finish step fails after the seal,
    /// the next append retries only the finish step; it used to seal again,
    /// leaving two terminators in one file.
    #[test]
    fn a_failed_rename_does_not_seal_twice() {
        // Lot 296: the dance that fails is the finish step's, the second of
        // the rotation (its first, the probe of `may_rotate_here`, passes;
        // a probe refused seals nothing: `a_thread_that_may_not_rotate_…`)
        struct FailOnce(std::sync::atomic::AtomicU32);
        impl ProtectionManager for FailOnce {
            fn with_mutable_dir(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
                let n = self.0.load(std::sync::atomic::Ordering::SeqCst);
                if n > 0 {
                    self.0.store(n - 1, std::sync::atomic::Ordering::SeqCst);
                    if n == 1 {
                        return Err(anyhow!("simulated dance failure"));
                    }
                }
                f()
            }
            fn register_active(&self, _path: &Path) -> Result<()> {
                Ok(())
            }
        }
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let prot = std::sync::Arc::new(FailOnce(std::sync::atomic::AtomicU32::new(0)));
        let mut log = open_log_with(&active, &kp, 2000, prot.clone());
        let mut i = 0;
        while log.active_bytes + 400 < 2000 {
            log.append(payload(i)).unwrap();
            i += 1;
        }
        prot.0.store(2, std::sync::atomic::Ordering::SeqCst);
        assert!(
            log.append(payload(i)).is_err(),
            "the first finish step fails"
        );
        log.append(payload(i + 1)).unwrap();
        drop(log);
        let seqs = list_archive_seqs(&active).unwrap();
        assert_eq!(seqs, vec![1]);
        let terminators = fs::read_to_string(archive_path(&active, 1))
            .unwrap()
            .lines()
            .filter(|l| l.contains("\"rotate\""))
            .count();
        assert_eq!(terminators, 1, "sealed exactly once");
        let report = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(report.total_records, i + 1);
    }

    // ── External audit NN-AUD-109 / NN-AUD-112 (lab PR 160) ──────────

    fn checkpoints(active: &Path) -> Vec<(u64, u64, String)> {
        manifest_events(active)
            .into_iter()
            .filter_map(|e| match e {
                ManifestEvent::ActiveCheckpoint {
                    seq,
                    bytes,
                    tail_hash,
                } => Some((seq, bytes, tail_hash)),
                _ => None,
            })
            .collect()
    }

    /// The open anchors a non-empty active file once, not again while
    /// nothing changed; an empty one is not anchored.
    #[test]
    fn open_checkpoints_a_non_empty_active_file_once() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        drop(open_log(&active, &kp, 1 << 30));
        assert!(checkpoints(&active).is_empty(), "nothing to anchor yet");
        let mut log = open_log(&active, &kp, 1 << 30);
        for i in 0..3 {
            log.append(payload(i)).unwrap();
        }
        let tail = log.last_hash().to_string();
        drop(log);
        drop(open_log(&active, &kp, 1 << 30));
        let len = fs::metadata(&active).unwrap().len();
        assert_eq!(checkpoints(&active), vec![(1, len, tail.clone())]);
        drop(open_log(&active, &kp, 1 << 30));
        assert_eq!(checkpoints(&active).len(), 1, "unchanged: no new row");
        let pk = key_at(&kp).verifying_key();
        assert_eq!(
            verify_log_set::<TestPayload>(&active, &pk)
                .unwrap()
                .checkpoints_verified,
            1
        );
    }

    /// External audit NN-AUD-109: before lab PR 160 an emptied active file
    /// verified as an empty chain. The checkpoint names what was there.
    #[test]
    fn emptying_the_active_file_after_a_checkpoint_is_detected() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = open_log(&active, &kp, 1 << 30);
        for i in 0..5 {
            log.append(payload(i)).unwrap();
        }
        log.checkpoint().unwrap();
        drop(log);
        verify_log_set::<TestPayload>(&active, &pk).unwrap();
        fs::write(&active, b"").unwrap();
        let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert!(
            matches!(err, LogSetError::CheckpointUnreachable { seq: 1, .. }),
            "{err:?}"
        );
        // cut, not emptied: same
        let mut log = open_log(&active, &kp, 1 << 30);
        log.append(payload(9)).unwrap();
        drop(log);
        assert!(matches!(
            verify_log_set::<TestPayload>(&active, &pk).unwrap_err(),
            LogSetError::CheckpointUnreachable { .. }
        ));
    }

    /// External audit NN-AUD-109: before lab PR 160 a deleted active file
    /// verified as "a never-created active file".
    #[test]
    fn deleting_the_active_file_with_archives_is_detected() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = open_log(&active, &kp, 2000);
        for i in 0..12 {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        assert!(!list_archive_seqs(&active).unwrap().is_empty());
        verify_log_set::<TestPayload>(&active, &pk).unwrap();
        fs::remove_file(&active).unwrap();
        let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert!(matches!(err, LogSetError::ActiveMissing { .. }), "{err:?}");
        let tail = manifest_tail_events::<PortableHost>(&active, TestPayload::KIND, &pk);
        assert!(active_missing(&active, &tail).is_some());
    }

    /// Lot M13: `n` rows, then a rotation that leaves the active file empty
    /// (the actions chain's rotation thread's), as the writer does them.
    fn rows_then_rotation(log: &mut RotatingChainLog<TestPayload, TestKey>, from: u64, n: u64) {
        for i in from..from + n {
            log.append(payload(i)).unwrap();
        }
        log.rotate().unwrap();
    }

    /// Lot M13 (the actions chain's test in the CI of #652: 446 rows of
    /// 482 verified, `Ok`): the newest archive removed while the active
    /// file after it is empty — its state from a rotation to the next row —
    /// and no checkpoint in its generation (one each 1000 rows or 10 min):
    /// the set verified `Ok`, its rows not counted, although the signed
    /// manifest records that archive's rotation.
    #[test]
    fn a_recorded_archive_gone_before_an_empty_active_is_detected() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = open_log(&active, &kp, 1 << 30);
        rows_then_rotation(&mut log, 0, 5);
        rows_then_rotation(&mut log, 5, 5);
        drop(log);
        assert!(checkpoints(&active).is_empty(), "no checkpoint names it");
        let whole = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!((whole.archives_verified, whole.total_records), (2, 10));
        fs::remove_file(archive_path(&active, 2)).unwrap();
        let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert!(
            matches!(err, LogSetError::RotatedArchiveMissing { seq: 2, .. }),
            "{err:?}"
        );
        // a retained set whose oldest archive was evicted is no removal:
        // the check is of the rotations past the newest archive (the
        // writer evicts the oldest only, so an `Evicted` row past the
        // newest never occurs with a budget of one archive or more)
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key_at(&kp),
            cfg(1 << 30, 1),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        rows_then_rotation(&mut log, 0, 5);
        rows_then_rotation(&mut log, 5, 5);
        drop(log);
        let kept = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!((kept.earliest_retained_seq, kept.total_records), (2, 5));
    }

    /// Lot M13 (the review of #659, F1): a set that rotates during every
    /// pass — here a new archive renamed in while each pass is held at the
    /// manifest's open — is never reported `Ok`: each pass alone verifies a
    /// prefix (`Ok`, its last archive's successors not counted), and after
    /// [`VERIFY_PASSES`] the verifier says it could not verify one state.
    #[test]
    fn a_set_rotating_through_every_pass_is_never_ok() {
        use std::sync::mpsc;
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let manifest = manifest_path(&active);
        let mut log = open_log(&active, &kp, 1 << 30);
        rows_then_rotation(&mut log, 0, 5);
        rows_then_rotation(&mut log, 5, 5);
        // the manifest each pass reads: as it was before the later
        // rotations (their rows not read yet)
        let read_before = fs::read(&manifest).unwrap();
        let later = VERIFY_PASSES as u64;
        for r in 0..later {
            rows_then_rotation(&mut log, 10 + 5 * r, 5);
        }
        drop(log);
        let whole = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(whole.total_records, 10 + 5 * later);
        // the archives the passes will see renamed in, one per pass
        let held: Vec<PathBuf> = (0..later)
            .map(|r| {
                let h = dir.path().join(format!("held-{r}"));
                fs::rename(archive_path(&active, 3 + r), &h).unwrap();
                h
            })
            .collect();
        fs::remove_file(&manifest).unwrap();
        let Ok(made) = std::process::Command::new("mkfifo").arg(&manifest).status() else {
            eprintln!("skipped: no mkfifo on this host");
            return;
        };
        assert!(made.success(), "mkfifo");
        let (a, m) = (active.clone(), manifest.clone());
        let rotor = std::thread::spawn(move || {
            for (r, h) in held.iter().enumerate() {
                // pass r has listed the archives and opens the manifest
                let mut w = OpenOptions::new().write(true).open(&m).unwrap();
                fs::rename(h, archive_path(&a, 3 + r as u64)).unwrap();
                w.write_all(&read_before).unwrap();
                // a fresh FIFO for the next pass before this one's end: its
                // open never joins the pipe pass r still reads
                fs::remove_file(&m).unwrap();
                let made = std::process::Command::new("mkfifo").arg(&m).status();
                assert!(made.is_ok_and(|s| s.success()), "mkfifo");
            }
        });
        let (tx, rx) = mpsc::channel();
        let a = active.clone();
        std::thread::spawn(move || {
            let _ = tx.send(verify_log_set::<TestPayload>(&a, &pk));
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the verifier ends");
        assert!(
            matches!(
                r,
                Err(LogSetError::SetKeptRotating { passes, .. }) if passes == VERIFY_PASSES
            ),
            "{r:?}"
        );
        rotor.join().unwrap();
    }

    /// Lot M13 (the actions chain's test in the CI of #652): the verifier
    /// lists the archives, then reads the manifest, the archives and the
    /// active file; a rotation between the two — here held at the
    /// manifest's open (a FIFO) — had it verify a prefix: the archives it
    /// listed and the fresh active file, `Ok`, the rotated archive's rows
    /// missing. It verifies again a set that changed during its pass.
    #[test]
    fn a_rotation_during_the_verify_is_not_a_shorter_chain() {
        use std::sync::mpsc;
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let manifest = manifest_path(&active);
        let mut log = open_log(&active, &kp, 1 << 30);
        rows_then_rotation(&mut log, 0, 5);
        rows_then_rotation(&mut log, 5, 5);
        // the manifest as the verifier read it: before the third rotation
        let read_before = fs::read(&manifest).unwrap();
        rows_then_rotation(&mut log, 10, 3);
        drop(log);
        assert_eq!(
            verify_log_set::<TestPayload>(&active, &pk)
                .unwrap()
                .total_records,
            13
        );
        // the set as the verifier lists it: archive 3 not renamed yet
        let held = dir.path().join("held");
        fs::rename(archive_path(&active, 3), &held).unwrap();
        let real = dir.path().join("manifest.real");
        fs::rename(&manifest, &real).unwrap();
        // a FIFO where the manifest is (this crate builds anywhere: a host
        // without `mkfifo` has no FIFO to hold the verifier on)
        let Ok(made) = std::process::Command::new("mkfifo").arg(&manifest).status() else {
            eprintln!("skipped: no mkfifo on this host");
            return;
        };
        assert!(made.success(), "mkfifo");
        let (a, m) = (active.clone(), manifest.clone());
        let rotor = std::thread::spawn(move || {
            // the verifier has listed the archives and opens the manifest
            let mut w = OpenOptions::new().write(true).open(&m).unwrap();
            // the rotation's rename, its `Rotated` row not read
            fs::rename(&held, archive_path(&a, 3)).unwrap();
            w.write_all(&read_before).unwrap();
            fs::rename(&real, &m).unwrap();
        });
        let (tx, rx) = mpsc::channel();
        let a = active.clone();
        std::thread::spawn(move || {
            let _ = tx.send(verify_log_set::<TestPayload>(&a, &pk));
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the verifier ends");
        rotor.join().unwrap();
        assert!(
            r.as_ref()
                .is_ok_and(|r| (r.archives_verified, r.total_records) == (3, 13)),
            "{r:?}"
        );
    }

    /// The newest archive and the active file both removed: the manifest
    /// still names what followed.
    #[test]
    fn deleting_the_newest_archive_and_the_active_is_detected() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = open_log(&active, &kp, 2000);
        for i in 0..30 {
            log.append(payload(i)).unwrap();
        }
        log.checkpoint().unwrap();
        drop(log);
        let seqs = list_archive_seqs(&active).unwrap();
        assert!(seqs.len() >= 2);
        fs::remove_file(archive_path(&active, *seqs.last().unwrap())).unwrap();
        fs::remove_file(&active).unwrap();
        let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert!(
            matches!(
                err,
                LogSetError::CheckpointUnreachable { .. } | LogSetError::ActiveMissing { .. }
            ),
            "{err:?}"
        );
    }

    /// External audit NN-AUD-112: the bounded boot check verifies the tail
    /// of the active file and finds a line that does not verify.
    #[test]
    fn verify_recent_checks_the_tail_and_finds_a_forged_line() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = open_log(&active, &kp, 1 << 30);
        for i in 0..20 {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        let whole = verify_recent::<TestPayload, PortableHost>(&active, &pk, 1 << 20).unwrap();
        assert_eq!((whole.lines, whole.whole_file), (20, true));
        let part = verify_recent::<TestPayload, PortableHost>(&active, &pk, 600).unwrap();
        assert!(!part.whole_file && part.lines < 20 && part.lines > 0);
        // a fabricated detection-shaped line at the end
        let forged = format!(
            "{{\"ts\":\"x\",\"seq\":99,\"data\":\"forged\",\"fmt_ver\":2,\"prev_hash\":\"{}\",\
             \"entry_hash\":\"{}\",\"agent_sig\":\"AAAA\"}}\n",
            "00".repeat(32),
            "11".repeat(32)
        );
        append_raw(&active, forged.as_bytes());
        assert!(verify_recent::<TestPayload, PortableHost>(&active, &pk, 1 << 20).is_err());
        assert!(verify_log_set::<TestPayload>(&active, &pk).is_err());
    }

    // ── Lab PR 256: the boot check says the class and where ──────────────

    /// The offset each line of `path` starts at.
    fn line_offsets(path: &Path) -> Vec<u64> {
        let body = fs::read(path).unwrap();
        let mut out = vec![0u64];
        for (i, c) in body.iter().enumerate() {
            if *c == b'\n' && i + 1 < body.len() {
                out.push(i as u64 + 1);
            }
        }
        out
    }

    /// `payload(i)`'s timestamp.
    fn ts(i: u64) -> Option<String> {
        Some(format!("2026-05-30T00:00:{i:02}.000000Z"))
    }

    /// `n` lines of the agent's key (`kp`), then `m` of another key, then
    /// `k` of the agent's again: an agent of another key — an e2e
    /// fixture's, started on the host with a key of its own (lot 255) —
    /// appended to the log, and the agent's next lines link to its tail.
    fn interleaved(dir: &Path, kp: &Path, n: u64, m: u64, k: u64) -> PathBuf {
        let active = dir.join("test.jsonl");
        let mut log = open_log(&active, kp, 1 << 30);
        for i in 0..n {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        let mut other = open_log(&active, &dir.join("other-key"), 1 << 30);
        for i in n..n + m {
            other.append(payload(i)).unwrap();
        }
        drop(other);
        let mut log = open_log(&active, kp, 1 << 30);
        for i in n + m..n + m + k {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        active
    }

    /// Lines another key signed recompute and link: the boot check names
    /// that class, counts them over the window, places the first and the
    /// last (line number and byte offset), and fails — a
    /// `chain_verify_failed` as before. `chain verify` fails at the first
    /// and says its hash recomputes.
    #[test]
    fn the_boot_check_counts_and_places_lines_another_key_signed() {
        let dir = TempDir::new().unwrap();
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let active = interleaved(dir.path(), &kp, 5, 3, 2);
        let at = line_offsets(&active);
        assert_eq!(at.len(), 10);
        let err = verify_recent::<TestPayload, PortableHost>(&active, &pk, 1 << 20).unwrap_err();
        assert_eq!(err.class(), "signed_by_another_key");
        let key = hex::encode(&pk.to_bytes()[..4]);
        assert_eq!(
            err,
            RecentError::SignedByAnotherKey(Box::new(ForeignLines {
                file: active.display().to_string(),
                count: 3,
                checked: 10,
                first: LinePos {
                    offset: at[5],
                    line: Some(6),
                    ts: ts(5)
                },
                last: LinePos {
                    offset: at[7],
                    line: Some(8),
                    ts: ts(7)
                },
                key: key.clone(),
            }))
        );
        let text = err.to_string();
        let want = format!(
            "3 of the 10 lines checked are signed by another key, from line 6 (byte {}, ts \
             2026-05-30T00:00:05.000000Z) to line 8 (byte {}, ts 2026-05-30T00:00:07.000000Z): \
             each one's entry_hash recomputes and its link to the line before it is intact, but \
             its signature does not verify with this agent's key (agent.sig.pub {key}…)",
            at[5], at[7]
        );
        assert!(text.contains(&want), "{text}");
        let full = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert!(
            matches!(full, LogSetError::SignatureInvalid { .. }),
            "{full:?}"
        );
        assert!(
            full.to_string().contains("its entry_hash recomputes"),
            "{full}"
        );
        // One line: said in the singular.
        let dir = TempDir::new().unwrap();
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let active = interleaved(dir.path(), &kp, 2, 1, 1);
        let text = verify_recent::<TestPayload, PortableHost>(&active, &pk, 1 << 20)
            .unwrap_err()
            .to_string();
        assert!(
            text.contains("1 of the 4 lines checked is signed by another key, line 3 (byte"),
            "{text}"
        );
        // Under the other key, the agent's own lines are the other key's.
        let other = key_at(&dir.path().join("other-key")).verifying_key();
        assert!(matches!(
            verify_recent::<TestPayload, PortableHost>(&active, &other, 1 << 20),
            Err(RecentError::SignedByAnotherKey(l)) if l.count == 3 && l.checked == 4
        ));
    }

    /// In a window that starts inside the file, lines are placed by their
    /// byte offset in the file: the index in the window (`entry 0`) was not
    /// their place.
    #[test]
    fn a_window_inside_the_file_places_lines_by_byte_offset() {
        let dir = TempDir::new().unwrap();
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let active = interleaved(dir.path(), &kp, 20, 2, 3);
        let at = line_offsets(&active);
        let len = fs::metadata(&active).unwrap().len();
        // The window starts in the middle of line 15: lines 16 to 25.
        let window = len - (at[14] + 10);
        let err = verify_recent::<TestPayload, PortableHost>(&active, &pk, window).unwrap_err();
        assert!(
            matches!(
                &err,
                RecentError::SignedByAnotherKey(l) if l.count == 2
                    && l.checked == 10
                    && l.first == LinePos { offset: at[20], line: None, ts: ts(20) }
                    && l.last == LinePos { offset: at[21], line: None, ts: ts(21) }
            ),
            "{err:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains(&format!(
                "2 of the 10 lines checked are signed by another key, from the line at byte {} \
                 (ts 2026-05-30T00:00:20.000000Z) to the line at byte {} (ts \
                 2026-05-30T00:00:21.000000Z)",
                at[20], at[21]
            )),
            "{text}"
        );
        // The window without them verifies.
        let tail = len - at[22];
        assert!(verify_recent::<TestPayload, PortableHost>(&active, &pk, tail).is_ok());
    }

    /// The other classes keep their name and stop the check at the first
    /// line, placed: a line altered after it was written
    /// (`content_altered`), a line removed (`link_broken`). Lines another
    /// key signed before such a line are counted in its report.
    #[test]
    fn altered_and_removed_lines_keep_their_class_and_place() {
        let dir = TempDir::new().unwrap();
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let active = dir.path().join("test.jsonl");
        let mut log = open_log(&active, &kp, 1 << 30);
        for i in 0..6 {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        let pristine = fs::read(&active).unwrap();
        let at = line_offsets(&active);
        // altered: line 3's data, its hash and signature as they were
        rewrite_line(&active, 2, |l| {
            l.replace("record-number-2-", "record-number-X-")
        });
        let err = verify_recent::<TestPayload, PortableHost>(&active, &pk, 1 << 20).unwrap_err();
        assert_eq!(err.class(), "content_altered");
        assert!(
            matches!(
                &err,
                RecentError::Broken(b) if b.pos.line == Some(3)
                    && b.pos.offset == at[2]
                    && matches!(b.line_break, LineBreak::ContentAltered { .. })
                    && b.signed_by_another_key_before == 0
            ),
            "{err:?}"
        );
        assert!(
            err.to_string().contains(&format!(
                "line 3 (byte {}, ts 2026-05-30T00:00:02.000000Z): its entry_hash does not \
                 recompute",
                at[2]
            )),
            "{err}"
        );
        // removed: line 3 gone, the next one no longer links
        fs::write(&active, &pristine).unwrap();
        let mut lines = raw_lines(&active);
        lines.remove(2);
        fs::write(&active, lines.join("\n") + "\n").unwrap();
        let err = verify_recent::<TestPayload, PortableHost>(&active, &pk, 1 << 20).unwrap_err();
        assert_eq!(err.class(), "link_broken");
        assert!(
            matches!(
                &err,
                RecentError::Broken(b) if b.pos == LinePos { offset: at[2], line: Some(3), ts: ts(3) }
                    && matches!(b.line_break, LineBreak::LinkBroken { .. })
            ),
            "{err:?}"
        );
        assert!(
            err.to_string()
                .contains("a line was removed, inserted or moved"),
            "{err}"
        );
        // another key's lines, then an altered line of the agent's
        fs::write(&active, &pristine).unwrap();
        let mut other = open_log(&active, &dir.path().join("other-key"), 1 << 30);
        for i in 6..8 {
            other.append(payload(i)).unwrap();
        }
        drop(other);
        let mut log = open_log(&active, &kp, 1 << 30);
        log.append(payload(8)).unwrap();
        drop(log);
        rewrite_line(&active, 8, |l| {
            l.replace("record-number-8-", "record-number-Y-")
        });
        let err = verify_recent::<TestPayload, PortableHost>(&active, &pk, 1 << 20).unwrap_err();
        assert!(
            matches!(
                &err,
                RecentError::Broken(b) if b.pos.line == Some(9)
                    && matches!(b.line_break, LineBreak::ContentAltered { .. })
                    && b.signed_by_another_key_before == 2
            ),
            "{err:?}"
        );
        assert!(
            err.to_string().ends_with(
                "; before it, 2 lines of the window signed by another key (their hash and link \
                 intact)"
            ),
            "{err}"
        );
    }

    /// Only a plain timestamp of a line that failed is quoted.
    #[test]
    fn only_a_plain_timestamp_is_quoted() {
        let v = |ts: &str| serde_json::json!({ "ts": ts });
        assert_eq!(
            plain_ts(&v("2026-10-20T08:35:00.123456Z")).as_deref(),
            Some("2026-10-20T08:35:00.123456Z")
        );
        assert_eq!(
            plain_ts(&v("2026-10-20T08:35:00+02:00")).as_deref(),
            Some("2026-10-20T08:35:00+02:00")
        );
        for bad in ["x\nERROR forged", "", "2026-10-20 08:35", &"1".repeat(41)] {
            assert_eq!(plain_ts(&v(bad)), None, "{bad:?}");
        }
        assert_eq!(plain_ts(&serde_json::json!({ "ts": 5 })), None);
        assert_eq!(plain_ts(&serde_json::json!({})), None);
    }

    // ── lot 314: the third bug hunt (BUG-107) ──

    /// BUG-107: a head names the line it names. (N, 0, H) right after a
    /// rotation is the last line of archive N-1; a head of nothing written
    /// (the genesis) is read as it is; no line ends at byte 0, so only the
    /// genesis holds there; an empty file holds no last line.
    #[test]
    fn a_head_at_byte_0_names_the_previous_archive_s_last_line() {
        assert_eq!(head_line(3, 0, "hhhh"), (2, None));
        assert_eq!(head_line(3, 120, "hhhh"), (3, Some(120)));
        assert_eq!(head_line(3, 0, GENESIS_PREV_HASH), (3, Some(0)));
        assert_eq!(head_line(1, 0, GENESIS_PREV_HASH), (1, Some(0)));
        assert_eq!(head_line(1, 0, "hhhh"), (1, Some(0)));
        assert_eq!(head_line(0, 0, "hhhh"), (0, Some(0)));
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("c.jsonl");
        assert!(
            holds_line_ending_at(&p, 0, GENESIS_PREV_HASH).unwrap(),
            "no read"
        );
        fs::write(&p, "").unwrap();
        assert!(!holds_line_ending_at(&p, 0, "hhhh").unwrap());
        assert!(!holds_last_line(&p, "hhhh").unwrap(), "an empty file");
        let a = r#"{"entry_hash":"aaaa"}"#;
        let t = r#"{"rotate":{},"entry_hash":"tttt"}"#;
        fs::write(&p, format!("{a}\n{t}\n")).unwrap();
        assert!(holds_last_line(&p, "tttt").unwrap());
        assert!(!holds_last_line(&p, "aaaa").unwrap(), "not the last line");
        fs::write(&p, format!("{a}\n")).unwrap();
        assert!(!holds_last_line(&p, "tttt").unwrap(), "its tail cut");
        fs::write(&p, format!("{a}\n{t}\n{a}\n")).unwrap();
        assert!(!holds_last_line(&p, "tttt").unwrap(), "a line after it");
        assert!(holds_last_line(&dir.path().join("none"), "tttt").is_err());
    }

    // ── lot 298: the external bug hunt's verifier and readers (BUG11, 28, 29) ──

    /// BUG11: a genuine line longer than the 64 KiB read-back window was
    /// reported as not held.
    #[test]
    fn a_line_longer_than_64k_is_still_held() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("c.jsonl");
        let a = r#"{"entry_hash":"aaaa"}"#;
        let b = format!(r#"{{"entry_hash":"bbbb","pad":"{}"}}"#, "x".repeat(70_000));
        fs::write(&p, format!("{a}\n{b}\n")).unwrap();
        let end = (a.len() + b.len() + 2) as u64;
        assert!(holds_line_ending_at(&p, (a.len() + 1) as u64, "aaaa").unwrap());
        assert!(
            holds_line_ending_at(&p, end, "bbbb").unwrap(),
            "the line ending at {end} is intact and carries bbbb"
        );
        // the same long line with another hash, or cut: not held
        assert!(!holds_line_ending_at(&p, end, "cccc").unwrap());
        let c = format!(r#"{{"entry_hash":"cccc","pad":"{}"}}"#, "x".repeat(70_000));
        fs::write(&p, format!("{a}\n{c}\n")).unwrap();
        assert!(!holds_line_ending_at(&p, end, "bbbb").unwrap());
        // a line that starts past the largest window (16 MiB) is not taken
        // for held: its start is not seen
        let huge = format!(
            r#"{{"entry_hash":"dddd","pad":"{}"}}"#,
            "x".repeat(17 * 1024 * 1024)
        );
        fs::write(&p, format!("{a}\n{huge}\n")).unwrap();
        let end = (a.len() + huge.len() + 2) as u64;
        assert!(!holds_line_ending_at(&p, end, "dddd").unwrap());
    }

    /// BUG28: a foreign entry the probe before the seal skipped got no
    /// `ForeignArchive` row (one met at the rename does).
    #[test]
    fn foreign_slot_skipped_before_the_seal_is_attested() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = open_log(&active, &kp, 2000);
        fs::write(archive_path(&active, 1), b"foreign\n").unwrap(); // after the open
        for i in 0..8 {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        let seqs = list_archive_seqs(&active).unwrap();
        assert!(
            seqs.len() >= 2 && seqs[0] == 1,
            "rotated past the slot: {seqs:?}"
        );
        // the foreign entry is still refused by the full verifier
        assert!(verify_log_set::<TestPayload>(&active, &pk).is_err());
        let attested = manifest_events(&active)
            .iter()
            .filter(|e| {
                matches!(e, ManifestEvent::ForeignArchive { seq: 1, entry_type, bytes: 8 } if entry_type == "file")
            })
            .count();
        assert_eq!(
            attested,
            1,
            "the foreign slot 1 skipped by the rotation has one ForeignArchive row: {:?}",
            manifest_events(&active)
        );
    }

    /// BUG28: the finish step fails once after the seal (the rename's
    /// dance refused); its retry from `pending_seal` still attests the slot
    /// the probe skipped, once.
    #[test]
    fn foreign_slot_skipped_before_a_retried_seal_is_attested() {
        // the dance refused once, the first time it runs on a sealed active
        // file: the finish step's (a dance before the seal passes)
        struct FailSealedOnce(PathBuf, std::sync::atomic::AtomicBool);
        impl ProtectionManager for FailSealedOnce {
            fn with_mutable_dir(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
                let sealed = fs::read_to_string(&self.0)
                    .ok()
                    .and_then(|b| b.lines().last().map(is_terminator_line))
                    .unwrap_or(false);
                if sealed && self.1.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return Err(anyhow!("simulated dance failure"));
                }
                f()
            }
            fn register_active(&self, _path: &Path) -> Result<()> {
                Ok(())
            }
        }
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let prot = std::sync::Arc::new(FailSealedOnce(
            active.clone(),
            std::sync::atomic::AtomicBool::new(false),
        ));
        let mut log = open_log_with(&active, &kp, 2000, prot.clone());
        let mut i = 0;
        while log.active_bytes + 400 < 2000 {
            log.append(payload(i)).unwrap();
            i += 1;
        }
        fs::write(archive_path(&active, 1), b"foreign\n").unwrap();
        prot.1.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            log.append(payload(i)).is_err(),
            "the first finish step fails"
        );
        assert!(log.pending_seal.is_some(), "sealed, not renamed");
        log.append(payload(i + 1)).unwrap();
        drop(log);
        assert_eq!(list_archive_seqs(&active).unwrap(), vec![1, 2]);
        let attested: Vec<u64> = manifest_events(&active)
            .into_iter()
            .filter_map(|e| match e {
                ManifestEvent::ForeignArchive { seq, .. } => Some(seq),
                _ => None,
            })
            .collect();
        assert_eq!(attested, vec![1], "attested once, at the retried finish");
    }

    fn rotate_twice(active: &Path, kp: &Path) {
        let mut log = open_log(active, kp, 2000);
        let mut i = 0;
        while list_archive_seqs(active).unwrap().len() < 2 {
            log.append(payload(i)).unwrap();
            i += 1;
            assert!(i < 1000);
        }
    }

    /// BUG29: genuine lines replayed after an archive's terminator verified
    /// and were counted.
    #[test]
    fn lines_after_an_archive_terminator_do_not_verify() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        rotate_twice(&active, &kp);
        let before = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        let a1 = archive_path(&active, 1);
        let a2 = archive_path(&active, 2);
        let head: Vec<String> = fs::read_to_string(&a2)
            .unwrap()
            .lines()
            .take(2)
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(head.len() == 2 && head.iter().all(|l| !l.contains("\"rotate\"")));
        let mut bytes = fs::read(&a1).unwrap();
        bytes.extend_from_slice(head.concat().as_bytes());
        fs::write(&a1, bytes).unwrap();
        let after = verify_log_set::<TestPayload>(&active, &pk);
        assert!(
            after.is_err(),
            "lines after archive 1's terminator accepted: {after:?} (before: {} records)",
            before.total_records
        );
        let e = after.unwrap_err().to_string();
        assert!(e.contains("after the file's terminator"), "{e}");
    }

    /// BUG29: a second terminator in one archive (sealed twice) does not
    /// verify either.
    #[test]
    fn two_terminators_in_one_archive_do_not_verify() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        rotate_twice(&active, &kp);
        verify_log_set::<TestPayload>(&active, &pk).unwrap();
        // archive 1 sealed again: a terminator chained off its terminator
        let a1 = archive_path(&active, 1);
        let body = fs::read_to_string(&a1).unwrap();
        let last: TerminatorLine = serde_json::from_str(body.lines().last().unwrap()).unwrap();
        let again = TerminatorLine::sealed(
            last.rotate.clone(),
            &key_at(&kp),
            &last.entry_hash,
            TestPayload::KIND,
            &SystemClock,
        )
        .unwrap();
        append_raw(&a1, to_jsonl(&again).unwrap().as_bytes());
        let e = verify_log_set::<TestPayload>(&active, &pk)
            .unwrap_err()
            .to_string();
        assert!(e.contains("after the file's terminator"), "{e}");
    }

    /// BUG29: in the active file too, nothing follows a terminator (the
    /// writer finishes a sealed file's rotation before it appends again).
    #[test]
    fn a_line_after_a_terminator_in_the_active_file_does_not_verify() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let tail = {
            let mut log = open_log(&active, &kp, 1 << 30);
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
            log.last_hash().to_string()
        };
        let term = TerminatorLine::sealed(
            RotateTerminator {
                fmt_ver: CHAINLOG_FMT_V3,
                this_seq: 1,
                next_seq: 2,
                record_count: 3,
                bytes: 0,
            },
            &key_at(&kp),
            &tail,
            TestPayload::KIND,
            &SystemClock,
        )
        .unwrap();
        append_raw(&active, to_jsonl(&term).unwrap().as_bytes());
        // sealed, not renamed (a rotation interrupted): verifies
        verify_log_set::<TestPayload>(&active, &pk).unwrap();
        // a genuine line chained off the terminator, appended to the file
        let line = ChainLine::sealed(payload(3), &key_at(&kp), &term.entry_hash).unwrap();
        append_raw(&active, to_jsonl(&line).unwrap().as_bytes());
        let e = verify_log_set::<TestPayload>(&active, &pk)
            .unwrap_err()
            .to_string();
        assert!(e.contains("after the file's terminator"), "{e}");
    }

    // ── External audit, Wave 3, lab PR 190 ─────────────────────────────

    /// EVD-017 (NN-AUD-280): an empty `<base>.000001` next to a valid
    /// active file, or an archive cut before its terminator, made
    /// `verify_log_set` hit `.expect("sealed archive ends in a terminator")`
    /// (an abort in a release build, so `nn-admin chain verify` reported no
    /// chain at all). It is a typed error naming the archive.
    #[test]
    fn an_archive_without_terminator_is_a_typed_error_not_a_panic() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(1 << 30, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..3 {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        verify_log_set::<TestPayload>(&active, &pk).expect("the active file alone verifies");
        let empty = archive_path(&active, 1);
        fs::File::create(&empty).unwrap();
        let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert_eq!(
            err,
            LogSetError::ArchiveWithoutTerminator {
                file: empty.display().to_string(),
                seq: 1,
            }
        );
        assert!(err.to_string().contains("no terminator"), "{err}");

        // A real archive cut before its terminator: the data lines left
        // verify, the terminator is gone.
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let k = key();
        let pk = k.verifying_key();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            k,
            cfg(2000, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..40 {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        verify_log_set::<TestPayload>(&active, &pk).expect("the set verifies");
        let arch = archive_path(&active, 1);
        let body = fs::read_to_string(&arch).unwrap();
        let cut: String = body
            .lines()
            .filter(|l| !is_terminator_line(l))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(!cut.is_empty() && cut.len() < body.len());
        fs::write(&arch, cut).unwrap();
        assert!(matches!(
            verify_log_set::<TestPayload>(&active, &pk),
            Err(LogSetError::ArchiveWithoutTerminator { seq: 1, .. })
        ));
    }

    /// EVD-022 (NN-AUD-283): an archive name is the canonical spelling of
    /// its seq — six digits with leading zeros, or more digits without one.
    /// Exactly six digits were accepted, so from seq 1,000,000 on the
    /// archives were invisible to listing, eviction, verification and the
    /// read verbs.
    #[test]
    fn archive_names_past_seq_999999_are_listed_and_other_spellings_are_not() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("log.jsonl");
        for name in [
            "log.jsonl.000999",
            "log.jsonl.1000000",
            "log.jsonl.00099",
            "log.jsonl.0123456",
            "log.jsonl.+00001",
            "log.jsonl.000998x",
            "log.jsonl.99999999999999999999999",
            "log.jsonl.18446744073709551615",
            "log.jsonl.manifest.jsonl",
            "other.jsonl.000997",
        ] {
            fs::write(dir.path().join(name), b"").unwrap();
        }
        assert_eq!(list_archive_seqs(&active).unwrap(), vec![999, 1_000_000]);
        assert_eq!(scan_max_archive_seq(&active).unwrap(), Some(1_000_000));
        assert_eq!(current_generation(&active), 1_000_001);
        assert_eq!(earliest_archive(&active), Some(999));
        assert_eq!(
            archive_path(&active, 1_000_000),
            dir.path().join("log.jsonl.1000000")
        );
        assert_eq!(
            archive_path(&active, 1_000_001),
            dir.path().join("log.jsonl.1000001")
        );
        assert_eq!(
            archives_newest_first(&active),
            vec![
                dir.path().join("log.jsonl.1000000"),
                dir.path().join("log.jsonl.000999")
            ]
        );
        // What the writer names, the lister reads back, up to 19 digits.
        for seq in [
            1,
            999_999,
            1_000_000,
            123_456_789,
            9_999_999_999_999_999_999,
        ] {
            let p = archive_path(&active, seq);
            assert_eq!(
                parse_archive_seq(&active, p.file_name().unwrap()),
                Some(seq)
            );
        }
    }

    /// EVD-022 (lab PR 190): with names past six digits listed, an archive
    /// named with a 19-digit seq must not make the verifier count up to it
    /// (the evicted-prefix check walked every seq below the earliest one):
    /// it answers at once, naming seq 1 as uncorroborated.
    #[test]
    fn a_huge_archive_seq_is_reported_at_once() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let pk = key().verifying_key();
        fs::write(dir.path().join("test.jsonl.9000000000000000000"), b"").unwrap();
        let t = std::time::Instant::now();
        assert_eq!(
            verify_log_set::<TestPayload>(&active, &pk),
            Err(LogSetError::UncorroboratedEviction { seq: 1 })
        );
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(current_generation(&active), 9_000_000_000_000_000_001);
    }

    /// EVD-017 (lab PR 190): the manifest checkpoints are reached by the
    /// offsets they name, without a list of every line's end (which grew
    /// with the file): checkpoints in archives and in the active file are
    /// all reached, and a cut below the last one is still found.
    #[test]
    fn checkpoints_are_reached_without_keeping_every_line_end() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = open_log(&active, &kp, 2000);
        for i in 0..40 {
            log.append(payload(i)).unwrap();
            if i % 7 == 3 {
                log.checkpoint().unwrap();
            }
        }
        let mut i = 40;
        while fs::read_to_string(&active).unwrap().lines().count() < 2 {
            log.append(payload(i)).unwrap();
            i += 1;
        }
        log.checkpoint().unwrap();
        drop(log);
        assert!(list_archive_seqs(&active).unwrap().len() >= 2);
        let r = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(r.checkpoints_verified, checkpoints(&active).len());
        assert!(r.checkpoints_verified >= 2, "{r:?}");
        // Cut the active file at a line boundary below its checkpoint.
        let body = fs::read_to_string(&active).unwrap();
        let first = body.lines().next().unwrap();
        fs::write(&active, format!("{first}\n")).unwrap();
        let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert!(
            matches!(&err, LogSetError::CheckpointUnreachable { reason, .. } if reason.contains("cut")),
            "{err:?}"
        );
    }

    // ── External audit, Wave 3, lab PR 204: pre-image v3 ────────────────

    /// A payload of the same shape as [`TestPayload`] written to another
    /// log: the transplant target of the EVD-008 tests.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct TwinPayload {
        ts: String,
        seq: u64,
        data: String,
    }

    impl ChainPayload for TwinPayload {
        const KIND: &'static str = "test_twin";
    }

    fn twin(i: u64) -> TwinPayload {
        let p = payload(i);
        TwinPayload {
            ts: p.ts,
            seq: p.seq,
            data: p.data,
        }
    }

    /// Every line of `path` (archives, active file or manifest), as on disk.
    fn raw_lines(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Every file of the set of `active`: archives ascending, the active
    /// file, the manifest.
    fn set_files(active: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = list_archive_seqs(active)
            .unwrap()
            .into_iter()
            .map(|s| archive_path(active, s))
            .collect();
        v.push(active.to_path_buf());
        v.push(manifest_path_for(active));
        v
    }

    /// The version field of one raw line of any type.
    fn line_fmt_ver(raw: &str) -> Option<u64> {
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        if let Some(r) = v.get("rotate") {
            r.get("fmt_ver").and_then(|f| f.as_u64())
        } else if let Some(m) = v.get("manifest") {
            m.get("fmt_ver").and_then(|f| f.as_u64())
        } else {
            v.get("fmt_ver").and_then(|f| f.as_u64())
        }
    }

    /// Replace line `n` (0-based, empty lines excluded) of `path`.
    fn rewrite_line(path: &Path, n: usize, f: impl Fn(&str) -> String) {
        let mut lines = raw_lines(path);
        lines[n] = f(&lines[n]);
        fs::write(path, lines.join("\n") + "\n").unwrap();
    }

    /// `"injected":"x"` before the closing brace of a JSON object line.
    fn inject_key(line: &str) -> String {
        format!("{},\"injected\":\"x\"}}", line.strip_suffix('}').unwrap())
    }

    /// EVD-007/EVD-008 (NN-AUD-273/274): every line type the writer
    /// produces — data lines, terminators, manifest rows (Rotated,
    /// Evicted, ActiveCheckpoint, TornTailRepaired) — is v3, and is its own
    /// canonical serialisation, byte for byte. On the starting code the
    /// lines were v2.
    #[test]
    fn every_line_the_writer_produces_is_v3_and_byte_canonical() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        {
            let mut log =
                RotatingChainLog::<TestPayload, _>::open(&active, key_at(&kp), cfg(900, 3), {
                    std::sync::Arc::new(NoProtection)
                })
                .unwrap();
            for i in 0..60 {
                log.append(payload(i)).unwrap();
                if i % 9 == 0 {
                    log.checkpoint().unwrap();
                }
            }
        }
        // A torn last write: repaired and attested at the next open.
        append_raw(&active, b"{\"ts\":\"torn");
        drop(open_log(&active, &kp, 900));
        let events = manifest_events(&active);
        for want in [
            "rotated",
            "evicted",
            "active_checkpoint",
            "torn_tail_repaired",
        ] {
            assert!(
                events
                    .iter()
                    .any(|e| serde_json::to_value(e).unwrap()["kind"] == want),
                "{want} row written"
            );
        }
        let mut terminators = 0;
        for file in set_files(&active) {
            for raw in raw_lines(&file) {
                assert_eq!(line_fmt_ver(&raw), Some(3), "{}: {raw}", file.display());
                let canonical = if is_terminator_line(&raw) {
                    terminators += 1;
                    serde_json::to_string(&serde_json::from_str::<TerminatorLine>(&raw).unwrap())
                } else if raw.starts_with("{\"manifest\":") {
                    serde_json::to_string(&serde_json::from_str::<ManifestLine>(&raw).unwrap())
                } else {
                    serde_json::to_string(
                        &serde_json::from_str::<ChainLine<TestPayload>>(&raw).unwrap(),
                    )
                }
                .unwrap();
                assert_eq!(canonical, raw, "round trip of {}", file.display());
            }
        }
        assert!(terminators >= 3, "rotated: {terminators}");
        let r = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!((r.legacy_lines, r.non_canonical_legacy), (0, 0));
        assert!(r.earliest_retained_seq > 1, "evicted: {r:?}");
    }

    /// EVD-007 (NN-AUD-273): a v3 line rewritten with a key the type does
    /// not have, its keys reordered, whitespace, or a value spelled with an
    /// escape decodes to the same line, so its hash and signature still
    /// verify; the bytes on disk are not what the agent wrote and the line
    /// is refused — by the full verifier, the boot check of the tail and the
    /// one-line check of the read verbs. On the starting code every one of
    /// these verified.
    #[test]
    fn a_v3_line_not_in_canonical_form_is_refused_everywhere() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        {
            let mut log = open_log(&active, &kp, 1 << 30);
            for i in 0..4 {
                log.append(payload(i)).unwrap();
            }
        }
        let pristine = fs::read(&active).unwrap();
        let line1 = raw_lines(&active)[1].clone();
        assert!(line_is_genuine::<TestPayload>(line1.as_bytes(), &pk));
        let rewrites: Vec<(&str, String)> = vec![
            ("an injected key", inject_key(&line1)),
            (
                "keys reordered",
                line1
                    .replacen("{\"ts\":", "{\"seq\":1,\"ts\":", 1)
                    .replacen(",\"seq\":1,", ",", 1),
            ),
            ("whitespace", line1.replacen("\"seq\":", "\"seq\": ", 1)),
            (
                "an escaped spelling",
                line1.replacen("record-", "\\u0072ecord-", 1),
            ),
        ];
        for (what, forged) in rewrites {
            assert_ne!(forged, line1, "{what}");
            let decoded: ChainLine<TestPayload> = serde_json::from_str(&forged).unwrap();
            assert_eq!(decoded.payload.data, payload(1).data, "{what}: same row");
            assert!(
                !line_is_genuine::<TestPayload>(forged.as_bytes(), &pk),
                "{what}: one-line check"
            );
            fs::write(&active, &pristine).unwrap();
            rewrite_line(&active, 1, |_| forged.clone());
            let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
            assert_eq!(
                err,
                LogSetError::NonCanonicalLine {
                    file: active.display().to_string(),
                    idx: 1
                },
                "{what}"
            );
            assert!(
                matches!(
                    verify_recent::<TestPayload, PortableHost>(&active, &pk, 1 << 20),
                    Err(RecentError::Broken(b)) if b.line_break == LineBreak::NotCanonical
                        && b.pos.line == Some(2)
                        && b.signed_by_another_key_before == 0
                ),
                "{what}: boot check"
            );
        }
        // A terminator and a manifest row are held to the same rule.
        fs::write(&active, &pristine).unwrap();
        {
            let mut log = open_log(&active, &kp, 900);
            for i in 4..30 {
                log.append(payload(i)).unwrap();
            }
        }
        verify_log_set::<TestPayload>(&active, &pk).unwrap();
        let archive = archive_path(&active, 1);
        let n = raw_lines(&archive).len();
        rewrite_line(&archive, n - 1, inject_key);
        assert!(matches!(
            verify_log_set::<TestPayload>(&active, &pk),
            Err(LogSetError::NonCanonicalLine { idx, .. }) if idx == n - 1
        ));
        rewrite_line(&archive, n - 1, |l| l.replace(",\"injected\":\"x\"", ""));
        verify_log_set::<TestPayload>(&active, &pk).unwrap();
        let manifest = manifest_path_for(&active);
        let m0 = raw_lines(&manifest)[0].clone();
        assert!(manifest_line_is_genuine(
            m0.as_bytes(),
            TestPayload::KIND,
            &pk
        ));
        rewrite_line(&manifest, 0, inject_key);
        assert!(!manifest_line_is_genuine(
            inject_key(&m0).as_bytes(),
            TestPayload::KIND,
            &pk
        ));
        assert!(matches!(
            verify_log_set::<TestPayload>(&active, &pk),
            Err(LogSetError::NonCanonicalLine { idx: 0, .. })
        ));
    }

    /// EVD-007: a v1/v2 line keeps the check it was written under — a key
    /// added to it still verifies (its signature never covered the bytes),
    /// and is counted, not refused.
    #[test]
    fn a_legacy_line_not_in_canonical_form_verifies_and_is_counted() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let k = key_at(&kp);
        let pk = k.verifying_key();
        let mut prev = GENESIS_PREV_HASH.to_string();
        for i in 0..3 {
            prev = append_v1(&active, payload(i), &k, &prev);
        }
        let r = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!((r.legacy_lines, r.non_canonical_legacy), (3, 0));
        rewrite_line(&active, 1, inject_key);
        let r = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            (r.total_records, r.legacy_lines, r.non_canonical_legacy),
            (3, 3, 1)
        );
        assert!(line_is_genuine::<TestPayload>(
            raw_lines(&active)[1].as_bytes(),
            &pk
        ));
    }

    /// EVD-008 (NN-AUD-274): the same agent key signs every rotating log.
    /// A line of one log moved into another whose payload has the same
    /// shape, at a position where `prev_hash` matches (the first line of
    /// both roots at GENESIS), no longer verifies; nor does one log's
    /// manifest put in place of another's. Two identical payloads hash
    /// differently in two logs. On the starting code the transplant
    /// verified.
    #[test]
    fn a_line_transplanted_between_logs_is_refused() {
        let dir = TempDir::new().unwrap();
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let a = dir.path().join("a.jsonl");
        let b = dir.path().join("b.jsonl");
        {
            let mut la = open_log(&a, &kp, 1 << 30);
            let mut lb = RotatingChainLog::<TwinPayload, _>::open(
                &b,
                key_at(&kp),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            )
            .unwrap();
            for i in 0..3 {
                la.append(payload(i)).unwrap();
                lb.append(twin(i)).unwrap();
            }
            la.checkpoint().unwrap();
            lb.checkpoint().unwrap();
        }
        verify_log_set::<TestPayload>(&a, &pk).unwrap();
        verify_log_set::<TwinPayload>(&b, &pk).unwrap();
        let a0 = raw_lines(&a)[0].clone();
        let b0 = raw_lines(&b)[0].clone();
        // Same payload, same prev_hash, same key: two digests.
        assert_eq!(
            serde_json::from_str::<ChainLine<TestPayload>>(&a0)
                .unwrap()
                .prev_hash,
            serde_json::from_str::<ChainLine<TwinPayload>>(&b0)
                .unwrap()
                .prev_hash
        );
        assert_ne!(a0, b0, "the entry_hash differs");
        assert!(line_is_genuine::<TestPayload>(a0.as_bytes(), &pk));
        assert!(!line_is_genuine::<TwinPayload>(a0.as_bytes(), &pk));
        // a's first line put in place of b's first line (b's file only).
        let b_body = fs::read(&b).unwrap();
        fs::write(&b, format!("{a0}\n")).unwrap();
        fs::remove_file(manifest_path_for(&b)).unwrap();
        assert!(matches!(
            verify_log_set::<TwinPayload>(&b, &pk),
            Err(LogSetError::EntryHashMismatch { idx: 0, .. })
        ));
        // a's manifest in place of b's.
        fs::write(&b, &b_body).unwrap();
        fs::copy(manifest_path_for(&a), manifest_path_for(&b)).unwrap();
        let err = verify_log_set::<TwinPayload>(&b, &pk).unwrap_err();
        assert!(
            matches!(&err, LogSetError::EntryHashMismatch { file, idx: 0, .. }
                if file.ends_with(".manifest.jsonl")),
            "{err:?}"
        );
        assert!(manifest_tail_events::<PortableHost>(&b, TwinPayload::KIND, &pk).is_empty());
        assert!(!manifest_tail_events::<PortableHost>(&b, TestPayload::KIND, &pk).is_empty());
    }

    /// EVD-008: the three line types are signed under three domains, per
    /// log; a kind outside `[a-z0-9_]{3,32}` has none.
    #[test]
    fn each_log_and_line_type_has_its_own_domain() {
        let mut seen = std::collections::HashSet::new();
        for kind in ["detections", "status_events", "netflow", "fim_drift"] {
            for role in [LineRole::Data, LineRole::Terminator, LineRole::Manifest] {
                let d = chain_domain(kind, role).unwrap();
                assert!(d.len() > 32 && d.ends_with(b"/v3\0"), "{d:?}");
                assert!(seen.insert(d), "{kind}/{role:?} unique");
            }
        }
        assert_eq!(
            chain_domain("detections", LineRole::Data).unwrap(),
            b"northnarrow/chainlog/detections/data/v3\0"
        );
        for bad in [
            "",
            "ab",
            "Detections",
            "a/b",
            "x".repeat(33).as_str(),
            "fim-drift",
        ] {
            assert!(chain_domain(bad, LineRole::Data).is_err(), "{bad:?}");
        }
    }

    /// EVD-008: once a set holds a v3 line, a later v2 line — even one the
    /// agent's key signed and that links — is refused, by the full verifier
    /// and the boot check. On the starting code it verified.
    #[test]
    fn an_old_format_line_after_v3_lines_is_refused() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let tail = {
            let mut log = open_log(&active, &kp, 1 << 30);
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
            log.last_hash().to_string()
        };
        let v2 =
            ChainLine::sealed_as(payload(3), Some(CHAINLOG_FMT_V2), &key_at(&kp), &tail).unwrap();
        append_raw(&active, to_jsonl(&v2).unwrap().as_bytes());
        assert!(line_is_genuine::<TestPayload>(
            to_jsonl(&v2).unwrap().trim_end().as_bytes(),
            &pk
        ));
        let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert!(
            matches!(err, LogSetError::LegacyAfterV3 { idx: 3, .. }),
            "{err:?}"
        );
        assert!(matches!(
            verify_recent::<TestPayload, PortableHost>(&active, &pk, 1 << 20),
            Err(RecentError::Broken(b))
                if b.line_break == LineBreak::LegacyAfterV3 && b.pos.line == Some(4)
        ));
    }

    /// A version this reader does not know is refused as such, not hashed
    /// as an old line.
    #[test]
    fn an_unknown_format_version_is_named() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        drop(open_log(&active, &kp, 1 << 30));
        let line = ChainLine {
            payload: payload(0),
            fmt_ver: Some(4),
            prev_hash: GENESIS_PREV_HASH.to_string(),
            entry_hash: "00".repeat(32),
            agent_sig: B64.encode([0u8; 64]),
        };
        fs::write(&active, to_jsonl(&line).unwrap()).unwrap();
        let err = verify_log_set::<TestPayload>(&active, &pk).unwrap_err();
        assert!(
            matches!(&err, LogSetError::Malformed { reason, .. } if reason.contains("fmt_ver 4")),
            "{err:?}"
        );
        assert!(seal_line(line.clone(), &key_at(&kp), TestPayload::KIND).is_err());
    }

    /// EVD-023 (NN-AUD-427): a pre-image that still carries its
    /// `entry_hash` or `agent_sig` is refused in every build (the invariant
    /// was a `debug_assert!`: a release build hashed it).
    #[test]
    fn a_pre_image_that_carries_its_seal_is_refused() {
        let k = key();
        let line = ChainLine::sealed(payload(0), &k, GENESIS_PREV_HASH).unwrap();
        let err = chain_digest(&line, TestPayload::KIND).unwrap_err();
        assert!(err.to_string().contains("carries its own"), "{err}");
        let mut half = line.clone();
        half.entry_hash.clear();
        assert!(chain_digest(&half, TestPayload::KIND).is_err());
        assert!(seal_line(line, &k, TestPayload::KIND).is_err());
    }

    /// Fixed key for the frozen vectors.
    fn frozen_key(dir: &Path) -> TestKey {
        let p = dir.join("frozen.key");
        fs::write(&p, format!("{}\n", "42".repeat(32))).unwrap();
        TestKey::load_or_bootstrap(&p).unwrap()
    }

    const FROZEN_ROW: &str = "{\"ts\":\"2026-10-09T00:00:00.000000Z\",\"seq\":7,\"data\":\"caf\u{e9} \\\"q\\\" \\\\ \\n\"";

    /// Frozen vectors. A v2 line built by hand, as the 0.0.1 writer did
    /// (`SHA-256(prev ‖ json)`, untagged), verifies byte for byte; a v3
    /// line's `entry_hash` is pinned (domain, layout and canonical bytes of
    /// the format). Both hashes were computed independently (Python
    /// `hashlib`) from the bytes below.
    #[test]
    fn frozen_v2_and_v3_vectors() {
        let dir = TempDir::new().unwrap();
        let k = frozen_key(dir.path());
        let pk = k.verifying_key();
        let prev = GENESIS_PREV_HASH;
        let sign = |pre: &[u8]| -> (String, String) {
            let d: [u8; 32] = Sha256::digest(pre).into();
            (hex::encode(d), B64.encode(k.sign(&d).to_bytes()))
        };
        let prev_bytes = hex::decode(prev).unwrap();
        // v2, by hand.
        let body = format!(
            "{FROZEN_ROW},\"fmt_ver\":2,\"prev_hash\":\"{prev}\",\"entry_hash\":\"\",\"agent_sig\":\"\"}}"
        );
        let (h2, s2) = sign(&[prev_bytes.as_slice(), body.as_bytes()].concat());
        assert_eq!(h2, FROZEN_V2_HASH);
        let v2 = format!(
            "{FROZEN_ROW},\"fmt_ver\":2,\"prev_hash\":\"{prev}\",\"entry_hash\":\"{h2}\",\"agent_sig\":\"{s2}\"}}"
        );
        let active = dir.path().join("frozen.jsonl");
        fs::write(&active, format!("{v2}\n")).unwrap();
        let r = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!((r.total_records, r.legacy_lines), (1, 1));
        // v3, by hand: the domain of `test_payload` data lines.
        let body3 = format!(
            "{FROZEN_ROW},\"fmt_ver\":3,\"prev_hash\":\"{prev}\",\"entry_hash\":\"\",\"agent_sig\":\"\"}}"
        );
        let (h3, s3) = sign(
            &[
                b"northnarrow/chainlog/test_payload/data/v3\0".as_slice(),
                prev_bytes.as_slice(),
                body3.as_bytes(),
            ]
            .concat(),
        );
        assert_eq!(h3, FROZEN_V3_HASH);
        let v3 = format!(
            "{FROZEN_ROW},\"fmt_ver\":3,\"prev_hash\":\"{prev}\",\"entry_hash\":\"{h3}\",\"agent_sig\":\"{s3}\"}}"
        );
        let decoded: ChainLine<TestPayload> = serde_json::from_str(&v3).unwrap();
        let written = ChainLine::sealed(decoded.payload, &k, prev).unwrap();
        assert_eq!(
            to_jsonl(&written).unwrap(),
            format!("{v3}\n"),
            "the writer's bytes"
        );
        fs::write(&active, format!("{v3}\n")).unwrap();
        let r = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!((r.total_records, r.legacy_lines), (1, 0));
        // The v2 line's signature does not make a v3 line (nor the reverse).
        let swapped = v2.replace("\"fmt_ver\":2", "\"fmt_ver\":3");
        assert!(!line_is_genuine::<TestPayload>(swapped.as_bytes(), &pk));
        let swapped = v3.replace("\"fmt_ver\":3", "\"fmt_ver\":2");
        assert!(!line_is_genuine::<TestPayload>(swapped.as_bytes(), &pk));
    }

    const FROZEN_V2_HASH: &str = "0435d58b4dd033a649fe3776d97df54399435a6a235b072b787e5d6ca8772dc0";
    const FROZEN_V3_HASH: &str = "84a1b49dca9cd4ef0622ccb78a9f5e62ac694524b20973471b89ceb9f0342bed";

    /// EVD-007/EVD-008, the upgrade: a set written by 0.0.1 (v2 data lines,
    /// a v2 terminator, a v2 manifest row — built here as that writer built
    /// them) is opened by this version and written on. The old lines keep
    /// their bytes and verify with their pre-image; every line written
    /// after them is v3; the set verifies end to end across the boundary.
    #[test]
    fn a_0_0_1_set_upgraded_keeps_its_lines_and_continues_in_v3() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let k = key_at(&kp);
        let pk = k.verifying_key();
        let kind = TestPayload::KIND;
        // 0.0.1: archive 1 (3 data lines + terminator), its Rotated row,
        // an active file of 2 lines chained off the terminator.
        let archive1 = archive_path(&active, 1);
        let mut prev = GENESIS_PREV_HASH.to_string();
        let mut bytes = 0u64;
        for i in 0..3 {
            let l = ChainLine::sealed_as(payload(i), Some(CHAINLOG_FMT_V2), &k, &prev).unwrap();
            let s = to_jsonl(&l).unwrap();
            bytes += s.len() as u64;
            append_and_fsync::<PortableHost>(&archive1, &s, 0o600).unwrap();
            prev = l.entry_hash;
        }
        let rotate = RotateTerminator {
            fmt_ver: CHAINLOG_FMT_V2,
            this_seq: 1,
            next_seq: 2,
            record_count: 3,
            bytes,
        };
        let term = TerminatorLine::sealed(rotate, &k, &prev, kind, &SystemClock).unwrap();
        append_and_fsync::<PortableHost>(&archive1, &to_jsonl(&term).unwrap(), 0o600).unwrap();
        let rotated = ManifestEntry {
            fmt_ver: CHAINLOG_FMT_V2,
            ts: stamp(&SystemClock),
            event: ManifestEvent::Rotated {
                seq: 1,
                terminator_hash: term.entry_hash.clone(),
                bytes,
                records: 3,
            },
        };
        let m = ManifestLine::sealed(rotated, &k, GENESIS_PREV_HASH, kind).unwrap();
        append_and_fsync::<PortableHost>(
            &manifest_path_for(&active),
            &to_jsonl(&m).unwrap(),
            0o600,
        )
        .unwrap();
        let mut prev = term.entry_hash.clone();
        for i in 3..5 {
            let l = ChainLine::sealed_as(payload(i), Some(CHAINLOG_FMT_V2), &k, &prev).unwrap();
            append_and_fsync::<PortableHost>(&active, &to_jsonl(&l).unwrap(), 0o600).unwrap();
            prev = l.entry_hash;
        }
        let r = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!((r.total_records, r.legacy_lines), (5, 7));
        let old: Vec<(PathBuf, Vec<u8>)> = set_files(&active)
            .into_iter()
            .map(|f| {
                let b = fs::read(&f).unwrap();
                (f, b)
            })
            .collect();
        // This version opens it and writes on, rotating twice.
        {
            let mut log = open_log(&active, &kp, 1500);
            for i in 5..30 {
                log.append(payload(i)).unwrap();
            }
            log.checkpoint().unwrap();
        }
        assert!(list_archive_seqs(&active).unwrap().len() >= 3, "rotated");
        // The old bytes are where they were: archive 1 and the manifest
        // unchanged up to their old end, the old active file the head of
        // archive 2.
        for (f, b) in &old {
            let now = if *f == active {
                fs::read(archive_path(&active, 2)).unwrap()
            } else {
                fs::read(f).unwrap()
            };
            assert!(now.starts_with(b), "{} keeps its old lines", f.display());
            let tail = String::from_utf8(now[b.len()..].to_vec()).unwrap();
            for raw in tail.lines().filter(|l| !l.is_empty()) {
                assert_eq!(
                    line_fmt_ver(raw),
                    Some(3),
                    "new line in {}: {raw}",
                    f.display()
                );
            }
        }
        for raw in raw_lines(&active) {
            assert_eq!(line_fmt_ver(&raw), Some(3));
        }
        let r = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            (r.total_records, r.legacy_lines, r.non_canonical_legacy),
            (30, 7, 0)
        );
    }

    /// Lab PR 249: one writing of a rotating set with a fixed key and a
    /// clock that moves 250 ms before each append: three rotations (each a
    /// terminator and a manifest `Rotated` row), then a checkpoint. Every
    /// file of the set, by name, with its bytes.
    fn write_rotating_set(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let kp = dir.join("fixed.key");
        fs::write(
            &kp,
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60\n",
        )
        .unwrap();
        let clock = std::sync::Arc::new(crate::clock::testing::FixedClock::at(
            "2026-01-01T00:00:05.000001Z",
        ));
        let active = dir.join("set.jsonl");
        let mut log = RotatingChainLog::<TestPayload, _>::open_with_clock(
            &active,
            TestKey::load_or_bootstrap(&kp).unwrap(),
            cfg(1600, 8),
            std::sync::Arc::new(NoProtection),
            clock.clone(),
        )
        .unwrap();
        for i in 0..12 {
            clock.advance(crate::time::SignedDuration::from_millis(250));
            log.append(payload(i)).unwrap();
        }
        clock.advance(crate::time::SignedDuration::from_secs(1));
        log.checkpoint().unwrap();
        drop(log);
        let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("set.jsonl")
            })
            .map(|p| {
                (
                    p.file_name().unwrap().to_str().unwrap().to_string(),
                    fs::read(&p).unwrap(),
                )
            })
            .collect();
        files.sort();
        files
    }

    /// Lab PR 249: the rows a rotating log stamps — its terminators and its
    /// manifest rows — carry its clock's time: with a fixed key and a clock
    /// of the caller's, the set written twice is the same bytes, every file,
    /// and verifies.
    #[test]
    fn a_fixed_clock_and_key_write_the_same_rotating_set_twice() {
        let (a, b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let first = write_rotating_set(a.path());
        let second = write_rotating_set(b.path());
        let names: Vec<&str> = first.iter().map(|(n, _)| n.as_str()).collect();
        let archives = names.len() - 2;
        assert!(archives >= 2, "{names:?}");
        let mut want = vec!["set.jsonl".to_string()];
        want.extend((1..=archives).map(|n| format!("set.jsonl.{n:06}")));
        want.push("set.jsonl.manifest.jsonl".to_string());
        assert_eq!(names, want);
        assert_eq!(first, second);
        let pk = TestKey::load_or_bootstrap(&a.path().join("fixed.key"))
            .unwrap()
            .verifying_key();
        let r = verify_log_set::<TestPayload>(&a.path().join("set.jsonl"), &pk).unwrap();
        assert_eq!((r.archives_verified, r.total_records), (archives, 12));
        // The stamps are the clock's: terminators and manifest rows in the
        // order they were written, the checkpoint a second after the last.
        let ts_of = |line: &str| -> String {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            v.get("ts")
                .or_else(|| v["manifest"].get("ts"))
                .and_then(|t| t.as_str())
                .unwrap()
                .to_string()
        };
        let text = |name: &str| {
            String::from_utf8(first.iter().find(|(n, _)| n == name).unwrap().1.clone()).unwrap()
        };
        let mut stamps = Vec::new();
        for seq in 1..=archives {
            let archive = text(&format!("set.jsonl.{seq:06}"));
            stamps.push(ts_of(archive.lines().last().unwrap()));
        }
        let manifest: Vec<String> = text("set.jsonl.manifest.jsonl")
            .lines()
            .map(ts_of)
            .collect();
        assert_eq!(
            manifest.len(),
            archives + 1,
            "the rotations and a checkpoint"
        );
        for (t, m) in stamps.iter().zip(&manifest) {
            assert_eq!(t, m, "a rotation's terminator and its manifest row");
            assert!(t.starts_with("2026-01-01T00:00:0"), "{t}");
            assert!(t.ends_with("0001Z"), "{t}");
        }
        assert!(stamps.windows(2).all(|w| w[0] < w[1]), "{stamps:?}");
        assert_eq!(manifest[archives], "2026-01-01T00:00:09.000001Z");
    }

    /// Lab PR 249: `open` stamps with the host's clock, as before.
    #[test]
    fn open_stamps_with_the_host_clock() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("host.jsonl");
        let before = crate::audit::format_ts(crate::time::Timestamp::now());
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key(),
            cfg(1600, 8),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        for i in 0..6 {
            log.append(payload(i)).unwrap();
        }
        log.checkpoint().unwrap();
        drop(log);
        let after = crate::audit::format_ts(crate::time::Timestamp::now());
        let manifest = fs::read_to_string(manifest_path_for(&active)).unwrap();
        let mut n = 0;
        for line in manifest.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let ts = v["manifest"]["ts"].as_str().unwrap();
            assert!(
                before.as_str() <= ts && ts <= after.as_str(),
                "{before} {ts} {after}"
            );
            n += 1;
        }
        assert!(n >= 2, "a rotation and a checkpoint: {manifest}");
    }

    // ── Lot 296 (external bug hunt, editions 1.2/1.3): the writer after a
    //    failed write, the repairs' attestations, the eviction ──

    use crate::chain_host::testing::{self as host, Fault, FaultyKey};

    fn faulty_log(active: &Path, kp: &Path, cap: u64) -> RotatingChainLog<TestPayload, FaultyKey> {
        RotatingChainLog::<TestPayload, _>::open(
            active,
            FaultyKey(key_at(kp)),
            cfg(cap, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap()
    }

    fn rotate_until(
        log: &mut RotatingChainLog<TestPayload, TestKey>,
        active: &Path,
        archives: usize,
        from: u64,
    ) -> u64 {
        let mut i = from;
        while list_archive_seqs(active).unwrap().len() < archives {
            log.append(payload(i)).unwrap();
            i += 1;
            assert!(i < from + 1000);
        }
        i
    }

    fn torn_repairs(active: &Path) -> Vec<(String, u64, u64, String)> {
        manifest_events(active)
            .into_iter()
            .filter_map(|e| match e {
                ManifestEvent::TornTailRepaired {
                    role,
                    recovered_len,
                    dropped_bytes,
                    dropped_sha256,
                } => Some((role, recovered_len, dropped_bytes, dropped_sha256)),
                _ => None,
            })
            .collect()
    }

    /// A protection whose release of `0` swaps that archive for a directory
    /// that is not empty: its removal (`unlink`) then fails, as an archive
    /// that cannot be removed does.
    struct SwapOnRelease(PathBuf);

    impl ProtectionManager for SwapOnRelease {
        fn with_mutable_dir(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
            f()
        }
        fn register_active(&self, _path: &Path) -> Result<()> {
            Ok(())
        }
        fn release(&self, path: &Path) -> Result<()> {
            if path == self.0 {
                fs::remove_file(path)?;
                fs::create_dir(path)?;
                fs::write(path.join("x"), b"x")?;
            }
            Ok(())
        }
    }

    /// BUG10 (b): an eviction pass that removes archive 1 and then fails on
    /// archive 2 keeps the `Evicted` row of 1 (it was lost with the pass's
    /// error: an eviction no row attests, `UncorroboratedEviction` for
    /// good). The pass stops there: removing 3 past it would leave a gap.
    #[test]
    fn unlinked_archive_gets_its_evicted_row() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let mut log = open_log(&active, &kp, 300);
        let i = rotate_until(&mut log, &active, 3, 0);
        drop(log);
        // the operator lowers the retention to one archive; archive 2
        // cannot be removed
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key_at(&kp),
            cfg(300, 1),
            std::sync::Arc::new(SwapOnRelease(archive_path(&active, 2))),
        )
        .unwrap();
        let mut j = i;
        while !archive_path(&active, 4).exists() {
            log.append(payload(j)).unwrap();
            j += 1;
            assert!(j < i + 100);
        }
        drop(log);
        assert!(
            !archive_path(&active, 1).exists(),
            "premise: archive 1 removed"
        );
        assert!(
            archive_path(&active, 2).is_dir(),
            "premise: the pass failed on 2"
        );
        assert!(
            archive_path(&active, 3).is_file(),
            "nothing removed past it"
        );
        let evicted: Vec<u64> = manifest_events(&active)
            .iter()
            .filter_map(|e| match e {
                ManifestEvent::Evicted {
                    seq,
                    terminator_hash,
                } => {
                    assert!(is_chain_hash(terminator_hash), "{terminator_hash}");
                    Some(*seq)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            evicted,
            [1],
            "archive 1 was removed by the eviction: its Evicted row, and no other"
        );
    }

    /// BUG10: the triage's case — a directory at archive 2's name is not an
    /// archive of the log: left in place, and the pass goes on past it, each
    /// archive it removes with its row.
    #[test]
    fn a_foreign_entry_past_the_retention_is_left_in_place() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let mut log = open_log(&active, &kp, 300);
        let i = rotate_until(&mut log, &active, 3, 0);
        drop(log);
        fs::rename(archive_path(&active, 2), dir.path().join("aside")).unwrap();
        fs::create_dir(archive_path(&active, 2)).unwrap();
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key_at(&kp),
            cfg(300, 1),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        let mut j = i;
        while !archive_path(&active, 4).exists() {
            log.append(payload(j)).unwrap();
            j += 1;
            assert!(j < i + 100);
        }
        drop(log);
        assert!(!archive_path(&active, 1).exists() && !archive_path(&active, 3).exists());
        assert!(
            archive_path(&active, 2).is_dir(),
            "the foreign entry is left in place"
        );
        let evicted: Vec<u64> = manifest_events(&active)
            .iter()
            .filter_map(|e| match e {
                ManifestEvent::Evicted { seq, .. } => Some(*seq),
                _ => None,
            })
            .collect();
        assert_eq!(evicted, [1, 3]);
    }

    /// BUG10 (a): an entry that is not an archive (a directory) at the
    /// oldest archive name no longer stops every eviction pass: it is left
    /// in place and the pass goes on past it, so the retention holds.
    #[test]
    fn unremovable_oldest_entry_does_not_block_retention() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key_at(&kp),
            cfg(300, 50),
            std::sync::Arc::new(NoProtection),
        )
        .unwrap();
        rotate_until(&mut log, &active, 5, 0);
        drop(log);
        fs::remove_file(archive_path(&active, 1)).unwrap();
        fs::create_dir(archive_path(&active, 1)).unwrap();
        let mut evicted = Vec::new();
        for _ in 0..3 {
            let (e, failed) = evict_excess_archives::<StdHost>(&active, 1, &NoProtection);
            assert!(failed.is_none(), "{failed:?}");
            evicted.extend(e.into_iter().map(|(s, _, _)| s));
        }
        let files = (2..=5u64)
            .filter(|s| archive_path(&active, *s).is_file())
            .count();
        assert!(
            files <= 1,
            "retention stuck: {files} archives left with max_archives = 1"
        );
        assert_eq!(
            evicted,
            [2, 3, 4],
            "each archive removed once, with its row"
        );
        assert!(archive_path(&active, 1).is_dir(), "left in place");
    }

    /// BUG17: a full disk stops a line part-way (its start stays in the
    /// file). The writer's next lines are not fused with it — the chain
    /// stays verifiable (it was Malformed for good) —, the cut is attested
    /// in the manifest, and the position (what the checkpoints name) is the
    /// file's again.
    #[test]
    fn append_after_a_short_write_keeps_the_chain_verifiable() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 1 << 30);
        for i in 0..2 {
            log.append(payload(i)).unwrap();
        }
        let len = fs::metadata(&active).unwrap().len();
        host::inject(Fault::ShortWrite {
            prefix: b"{\"ts\"",
            keep: 50,
        });
        assert!(log.append(payload(2)).is_err(), "premise: the disk is full");
        let left = host::left_behind();
        assert_eq!(left.len(), 1);
        assert_eq!(fs::metadata(&active).unwrap().len(), len + 50, "premise");
        for i in 3..5 {
            log.append(payload(i)).unwrap();
        }
        assert_eq!(log.position().1, fs::metadata(&active).unwrap().len());
        log.checkpoint().unwrap();
        drop(log);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(
            r.as_ref()
                .is_ok_and(|r| r.total_records == 4 && r.checkpoints_verified >= 1),
            "chain broken for good after one failed append: {r:?}"
        );
        assert_eq!(
            torn_repairs(&active),
            [("active".to_string(), len, 50, sha256_hex(&left[0]))]
        );
    }

    /// BUG17 for the deferred lines (a group commit): the line cut short is
    /// not glued to the next one, which chains off the last whole line.
    #[test]
    fn a_failed_append_does_not_glue_the_next_row_to_its_fragment() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 1 << 30);
        let first = log.append_deferred(payload(0)).unwrap();
        host::inject(Fault::ShortWrite {
            prefix: b"{\"ts\"",
            keep: 1,
        });
        assert!(log.append_deferred(payload(1)).is_err());
        log.append_deferred(payload(2)).unwrap();
        log.sync().unwrap();
        drop(log);
        let text = fs::read_to_string(&active).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let second: ChainLine<TestPayload> = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(
            (second.payload.seq, second.prev_hash.as_str()),
            (2, first.as_str())
        );
        verify_log_set::<TestPayload>(&active, &pk).unwrap();
    }

    /// BUG27: the line is written whole, its fsync fails: the next line
    /// chains off it, the file's tail — `last_hash` and the position did not
    /// move, and the next line forked the chain (PrevHashMismatch). The same
    /// with a real failed fsync (a pipe's `EINVAL`) on the agent's host:
    /// nn-linux's `a_real_failed_fsync_does_not_fork_the_chain`.
    #[test]
    fn fsync_failure_after_the_write_does_not_fork_the_chain() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 1 << 30);
        log.append(payload(0)).unwrap();
        host::inject(Fault::SyncFails { prefix: b"{\"ts\"" });
        assert!(log.append(payload(1)).is_err(), "premise: the fsync fails");
        assert_eq!(host::armed(), 0);
        log.append(payload(2)).unwrap();
        assert_eq!(log.position().1, fs::metadata(&active).unwrap().len());
        log.checkpoint().unwrap();
        drop(log);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(
            r.as_ref().is_ok_and(|r| r.total_records == 3),
            "the chain forked after a failed fsync: {r:?}"
        );
        assert!(torn_repairs(&active).is_empty(), "nothing cut");
    }

    /// BUG27 for the manifest: a manifest row written whole whose fsync
    /// fails. The next row chains off it — the manifest's own chain did not
    /// move, and its next row forked it (the whole set refused).
    #[test]
    fn a_failed_manifest_fsync_does_not_fork_the_manifest() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 1 << 30);
        log.append(payload(0)).unwrap();
        log.checkpoint().unwrap();
        log.append(payload(1)).unwrap();
        host::inject(Fault::SyncFails {
            prefix: b"{\"manifest\"",
        });
        assert!(log.checkpoint().is_err(), "premise: the fsync fails");
        assert_eq!(host::armed(), 0);
        log.append(payload(2)).unwrap();
        log.checkpoint().unwrap();
        drop(log);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(
            r.as_ref().is_ok_and(|r| r.checkpoints_verified == 3),
            "the manifest forked after a failed fsync: {r:?}"
        );
    }

    /// BUG27 for the manifest, a row cut short: its fragment is replaced by
    /// the row attesting it, and the manifest's chain goes on.
    #[test]
    fn a_short_manifest_row_is_replaced_by_its_attestation() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 1 << 30);
        log.append(payload(0)).unwrap();
        log.checkpoint().unwrap();
        let len = fs::metadata(manifest_path_for(&active)).unwrap().len();
        log.append(payload(1)).unwrap();
        host::inject(Fault::ShortWrite {
            prefix: b"{\"manifest\"",
            keep: 33,
        });
        assert!(log.checkpoint().is_err(), "premise: the disk is full");
        let left = host::left_behind();
        log.append(payload(2)).unwrap();
        log.checkpoint().unwrap();
        drop(log);
        verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(
            torn_repairs(&active),
            [("manifest".to_string(), len, 33, sha256_hex(&left[0]))]
        );
    }

    /// BUG27 for the seal: the terminator is written whole, its fsync fails.
    /// The next append finishes that rotation — the file was sealed a second
    /// time (two terminators: the archive refused).
    #[test]
    fn a_failed_seal_fsync_finishes_its_rotation_once() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 2000);
        host::inject(Fault::SyncFails {
            prefix: b"{\"rotate\"",
        });
        let mut i = 0;
        let failed = loop {
            if log.append(payload(i)).is_err() {
                break i;
            }
            i += 1;
            assert!(i < 100);
        };
        assert_eq!(host::armed(), 0, "premise: the seal's fsync failed");
        assert!(
            list_archive_seqs(&active).unwrap().is_empty(),
            "premise: not renamed"
        );
        let fsyncs = log.fsyncs();
        log.append(payload(failed + 1)).unwrap();
        assert_eq!(
            log.fsyncs(),
            fsyncs + 2,
            "the sealed file synced again before its rename, then the line"
        );
        for j in failed + 2..failed + 4 {
            log.append(payload(j)).unwrap();
        }
        drop(log);
        assert_eq!(list_archive_seqs(&active).unwrap(), [1]);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(
            r.as_ref().is_ok_and(|r| r.total_records == failed + 3),
            "the seal written twice: {r:?}"
        );
        assert!(
            manifest_events(&active)
                .iter()
                .any(|e| matches!(e, ManifestEvent::Rotated { seq: 1, .. }))
        );
    }

    /// A seal cut short (a full disk): its fragment is cut and attested, and
    /// the rotation is done again, with one terminator.
    #[test]
    fn a_short_seal_is_cut_and_its_rotation_done_again() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 2000);
        host::inject(Fault::ShortWrite {
            prefix: b"{\"rotate\"",
            keep: 20,
        });
        let mut i = 0;
        let failed = loop {
            if log.append(payload(i)).is_err() {
                break i;
            }
            i += 1;
            assert!(i < 100);
        };
        let left = host::left_behind();
        assert_eq!(left.len(), 1, "premise: the seal cut short");
        for j in failed + 1..failed + 4 {
            log.append(payload(j)).unwrap();
        }
        drop(log);
        assert_eq!(list_archive_seqs(&active).unwrap(), [1]);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(
            r.as_ref().is_ok_and(|r| r.total_records == failed + 3),
            "{r:?}"
        );
        let cut = torn_repairs(&active);
        assert_eq!(cut.len(), 1);
        assert_eq!((cut[0].0.as_str(), cut[0].2), ("active", 20));
        assert_eq!(cut[0].3, sha256_hex(&left[0]));
    }

    /// BUG39: the torn tail of the active file is attested before it is
    /// cut. It was cut first: when the attestation then failed once, no
    /// later open found a torn tail to attest.
    #[test]
    fn a_torn_tail_cut_is_attested_even_if_the_first_attestation_fails() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        {
            let mut log = open_log(&active, &kp, 1 << 30);
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
        }
        let fragment = b"{\"payload\":{\"ts\":\"2026-05-30T00:00:03";
        append_raw(&active, fragment);
        let len_torn = fs::metadata(&active).unwrap().len();
        // the manifest cannot be written once (the triage made it a
        // dangling symlink; here its open fails)
        host::inject(Fault::OpenFails {
            suffix: ".manifest.jsonl",
        });
        let first = RotatingChainLog::<TestPayload, _>::open(
            &active,
            FaultyKey(key_at(&kp)),
            cfg(1 << 30, 50),
            std::sync::Arc::new(NoProtection),
        );
        assert!(first.is_err(), "premise: the first attestation fails");
        assert_eq!(host::armed(), 0);
        drop(first);
        let truncated = fs::metadata(&active).unwrap().len() < len_torn;
        drop(open_log(&active, &kp, 1 << 30));
        let attested = torn_repairs(&active);
        assert!(
            !truncated || !attested.is_empty(),
            "the active file was cut ({len_torn} -> {} bytes) and no open attested it: {:?}",
            fs::metadata(&active).unwrap().len(),
            manifest_events(&active)
        );
        assert_eq!(
            attested,
            [(
                "active".to_string(),
                len_torn - fragment.len() as u64,
                fragment.len() as u64,
                sha256_hex(fragment)
            )]
        );
        assert_eq!(
            fs::metadata(&active).unwrap().len(),
            len_torn - fragment.len() as u64
        );
    }

    /// BUG39 for the manifest's own torn tail: its attestation goes in the
    /// manifest itself, so it replaces the fragment in one write. A first
    /// attempt that fails (the manifest cannot be opened), or writes only
    /// the start of the row, leaves a torn tail the next open repairs: the
    /// manifest is never shorter without the row that says so.
    #[test]
    fn a_torn_manifest_tail_is_attested_even_if_the_first_attestation_fails() {
        // a fragment shorter than the attesting row, the same cut short,
        // and one longer than the row (cut after it)
        let short = b"{\"manifest\":{\"fmt_ver\":3,\"ts\":\"2026-05".to_vec();
        let long = [
            b"{\"manifest\":{\"fmt_ver\":3,\"ts\":\"".as_slice(),
            &[b'x'; 2000],
        ]
        .concat();
        for (partial, fragment) in [(false, short.clone()), (true, short), (false, long)] {
            let dir = TempDir::new().unwrap();
            let active = dir.path().join("test.jsonl");
            let kp = dir.path().join("key");
            let pk = key_at(&kp).verifying_key();
            {
                let mut log = open_log(&active, &kp, 1 << 30);
                log.append(payload(0)).unwrap();
                log.checkpoint().unwrap();
                log.append(payload(1)).unwrap();
                log.checkpoint().unwrap();
            }
            let manifest = manifest_path_for(&active);
            let clean_rows = fs::read(&manifest).unwrap();
            let clean = clean_rows.len() as u64;
            append_raw(&manifest, &fragment);
            if partial {
                host::inject(Fault::ShortWriteAt { keep: 12 });
            } else {
                host::inject(Fault::OpenFails {
                    suffix: ".manifest.jsonl",
                });
            }
            let first = RotatingChainLog::<TestPayload, _>::open(
                &active,
                FaultyKey(key_at(&kp)),
                cfg(1 << 30, 50),
                std::sync::Arc::new(NoProtection),
            );
            assert!(first.is_err(), "premise: the first attestation fails");
            assert_eq!(host::armed(), 0);
            drop(first);
            assert!(
                fs::metadata(&manifest).unwrap().len() > clean,
                "partial {partial}: the manifest was cut and its attestation failed"
            );
            drop(open_log(&active, &kp, 1 << 30));
            let attested = torn_repairs(&active);
            assert_eq!(attested.len(), 1, "partial {partial}: {attested:?}");
            assert_eq!((attested[0].0.as_str(), attested[0].1), ("manifest", clean));
            if !partial {
                assert_eq!(attested[0].3, sha256_hex(&fragment));
            }
            verify_log_set::<TestPayload>(&active, &pk).unwrap();
            // Cut after its row: the clean rows as they were, then whole
            // genuine rows only, the attestation first, and the newline
            // that ends the last. No byte of the fragment can stand in a
            // genuine row. (The check looked for the long fragment's `xxx`
            // in the whole text, where a base64 `agent_sig` holds it too,
            // in about one run in 300 of this test.)
            let bytes = fs::read(&manifest).unwrap();
            let (kept, rest) = bytes.split_at(clean.min(bytes.len() as u64) as usize);
            assert!(
                kept == clean_rows,
                "partial {partial}: the clean rows changed"
            );
            let shown = String::from_utf8_lossy(rest);
            assert!(
                rest.ends_with(b"\n"),
                "partial {partial}: cut inside a row: {shown}"
            );
            let rows: Vec<&[u8]> = rest[..rest.len() - 1].split(|&b| b == b'\n').collect();
            for row in &rows {
                assert!(
                    manifest_line_is_genuine(row, TestPayload::KIND, &pk),
                    "partial {partial}: a line past the clean rows is not a row: {shown}"
                );
            }
            assert!(
                matches!(
                    serde_json::from_slice::<ManifestLine>(rows[0]).map(|l| l.manifest.event),
                    Ok(ManifestEvent::TornTailRepaired { .. })
                ),
                "partial {partial}: the attestation is not where the fragment was: {shown}"
            );
        }
    }

    /// The writer's re-read after a failure is itself retried: while the
    /// tail cannot be read again, appends fail and write nothing; once it
    /// can, the chain goes on whole.
    #[test]
    fn a_tail_that_cannot_be_read_again_keeps_the_next_lines_out() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 1 << 30);
        log.append(payload(0)).unwrap();
        host::inject(Fault::ShortWrite {
            prefix: b"{\"ts\"",
            keep: 10,
        });
        assert!(log.append(payload(1)).is_err());
        // the cut's attestation cannot be written: the manifest cannot open
        host::inject(Fault::OpenFails {
            suffix: ".manifest.jsonl",
        });
        let torn = fs::read(&active).unwrap();
        assert!(log.append(payload(2)).is_err());
        assert_eq!(
            fs::read(&active).unwrap(),
            torn,
            "nothing cut, nothing written"
        );
        log.append(payload(3)).unwrap();
        drop(log);
        let r = verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(r.total_records, 2);
        assert_eq!(torn_repairs(&active).len(), 1);
    }

    /// The first line of a fresh active file (after a rotation) cut short:
    /// the file holds only the fragment, cut; the next line chains off the
    /// seal of the archive, not the genesis.
    #[test]
    fn the_first_line_after_a_rotation_cut_short_chains_off_the_seal() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 2000);
        let mut i = 0;
        while list_archive_seqs(&active).unwrap().is_empty() {
            log.append(payload(i)).unwrap();
            i += 1;
            assert!(i < 100);
        }
        // the line that rotated is in the fresh file: put that file back to
        // empty, as right after the rotation
        let moved = fs::read(&active).unwrap();
        assert_eq!(moved.iter().filter(|b| **b == b'\n').count(), 1);
        fs::write(&active, b"").unwrap();
        drop(log);
        let mut log = faulty_log(&active, &kp, 2000);
        host::inject(Fault::ShortWrite {
            prefix: b"{\"ts\"",
            keep: 30,
        });
        assert!(log.append(payload(i)).is_err());
        log.append(payload(i + 1)).unwrap();
        drop(log);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(r.as_ref().is_ok_and(|r| r.total_records == i), "{r:?}");
    }

    /// An active file emptied under the running writer, then a failed write:
    /// the re-read roots the next line as an open would (here the genesis:
    /// no rotation yet), not off the line that is gone.
    #[test]
    fn a_file_emptied_under_the_writer_is_rooted_as_the_open_roots_it() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 1 << 30);
        log.append(payload(0)).unwrap();
        log.append(payload(1)).unwrap();
        fs::write(&active, b"").unwrap();
        host::inject(Fault::ShortWrite {
            prefix: b"{\"ts\"",
            keep: 0,
        });
        assert!(log.append(payload(2)).is_err());
        log.append(payload(3)).unwrap();
        assert_eq!(log.position().1, fs::metadata(&active).unwrap().len());
        drop(log);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(r.as_ref().is_ok_and(|r| r.total_records == 1), "{r:?}");
    }

    /// A failed fsync of deferred lines poisons the writer too: what the
    /// file still holds after it is not known — a device that failed the
    /// fsync may have dropped the lines (here: cut by the test). The next
    /// line chains off what the file holds, not off a line that is gone.
    #[test]
    fn lines_a_failed_sync_lost_are_not_chained_off() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 1 << 30);
        log.append_deferred(payload(0)).unwrap();
        log.sync().unwrap();
        let len = fs::metadata(&active).unwrap().len();
        host::inject(Fault::SyncFails { prefix: b"{\"ts\"" });
        log.append_deferred(payload(1)).unwrap();
        assert!(log.sync().is_err(), "premise: the fsync fails");
        // the device dropped the line
        OpenOptions::new()
            .write(true)
            .open(&active)
            .unwrap()
            .set_len(len)
            .unwrap();
        log.append(payload(2)).unwrap();
        drop(log);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(r.as_ref().is_ok_and(|r| r.total_records == 2), "{r:?}");
    }

    /// A line kept after its failed fsync is counted in its file's records:
    /// the seal and its `Rotated` row say how many lines the file holds.
    #[test]
    fn a_line_kept_after_its_failed_fsync_is_counted_in_the_seal() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let mut log = faulty_log(&active, &kp, 2000);
        log.append(payload(0)).unwrap();
        host::inject(Fault::SyncFails { prefix: b"{\"ts\"" });
        assert!(log.append(payload(1)).is_err(), "premise: the fsync fails");
        let mut i = 2;
        while list_archive_seqs(&active).unwrap().is_empty() {
            log.append(payload(i)).unwrap();
            i += 1;
            assert!(i < 100);
        }
        drop(log);
        let lines = fs::read_to_string(archive_path(&active, 1))
            .unwrap()
            .lines()
            .filter(|l| !l.contains("\"rotate\""))
            .count() as u64;
        let records: Vec<u64> = manifest_events(&active)
            .iter()
            .filter_map(|e| match e {
                ManifestEvent::Rotated { records, .. } => Some(*records),
                _ => None,
            })
            .collect();
        assert_eq!(records, [lines], "the kept line counted");
    }

    /// A manifest whose tail cannot be read again after a failed write keeps
    /// the writer poisoned: its next row is not glued to the fragment once
    /// the manifest reads again.
    #[test]
    fn a_manifest_that_cannot_be_read_again_keeps_its_next_rows_out() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let mut log = faulty_log(&active, &kp, 1 << 30);
        log.append(payload(0)).unwrap();
        log.checkpoint().unwrap();
        log.append(payload(1)).unwrap();
        host::inject(Fault::ShortWrite {
            prefix: b"{\"manifest\"",
            keep: 25,
        });
        assert!(log.checkpoint().is_err(), "premise: the disk is full");
        // the manifest cannot be read: a directory in its place for a while
        let manifest = manifest_path_for(&active);
        let aside = dir.path().join("aside");
        fs::rename(&manifest, &aside).unwrap();
        fs::create_dir(&manifest).unwrap();
        log.append(payload(2)).unwrap();
        assert!(log.checkpoint().is_err(), "its tail cannot be read");
        fs::remove_dir(&manifest).unwrap();
        fs::rename(&aside, &manifest).unwrap();
        log.append(payload(3)).unwrap();
        log.checkpoint().unwrap();
        drop(log);
        verify_log_set::<TestPayload>(&active, &pk).unwrap();
        assert_eq!(torn_repairs(&active).len(), 1);
    }

    /// A protection whose dance (a new name in the protected directory) is
    /// refused once `refused` is set: a writer's thread without the right to
    /// lift the directory's immutability.
    struct NoDanceAfter(std::sync::atomic::AtomicBool);

    impl ProtectionManager for NoDanceAfter {
        fn with_mutable_dir(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
            if self.0.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(anyhow!("lifting immutability: Operation not permitted"));
            }
            f()
        }
        fn register_active(&self, _path: &Path) -> Result<()> {
            Ok(())
        }
    }

    /// The lab (lot 296): the actions chain's rows are written by threads
    /// that may not lift the state directory's immutability. A log opened
    /// empty had no manifest, so the repair after a short write could not be
    /// attested, nor the fragment cut: every later row was lost. The open
    /// now creates the manifest (empty), and the repair appends to it.
    #[test]
    fn a_writer_that_may_not_lift_the_directory_still_attests_its_repair() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let prot = std::sync::Arc::new(NoDanceAfter(std::sync::atomic::AtomicBool::new(false)));
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            FaultyKey(key_at(&kp)),
            cfg(1 << 30, 50),
            prot.clone(),
        )
        .unwrap();
        prot.0.store(true, std::sync::atomic::Ordering::Relaxed);
        log.append_deferred(payload(0)).unwrap();
        host::inject(Fault::ShortWrite {
            prefix: b"{\"ts\"",
            keep: 64,
        });
        assert!(
            log.append_deferred(payload(1)).is_err(),
            "premise: the disk is full"
        );
        log.append_deferred(payload(2)).unwrap();
        log.sync().unwrap();
        drop(log);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(r.as_ref().is_ok_and(|r| r.total_records == 2), "{r:?}");
        assert_eq!(torn_repairs(&active).len(), 1);
    }

    /// Lot 296 (lot 295's finding): the actions chain's rows are written by
    /// threads that may not lift the state directory. Its rotation sealed
    /// the file, failed the rename, and every later line was lost (a sealed
    /// file takes none). Now nothing is sealed on such a thread: the lines go
    /// on past the cap, and a thread that may rotates — every line kept, the
    /// chain verifiable across the rotation.
    #[test]
    fn a_thread_that_may_not_rotate_keeps_its_lines_past_the_cap() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let prot = std::sync::Arc::new(NoDanceAfter(std::sync::atomic::AtomicBool::new(false)));
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key_at(&kp),
            cfg(2000, 50),
            prot.clone(),
        )
        .unwrap();
        prot.0.store(true, std::sync::atomic::Ordering::Relaxed);
        for i in 0..20 {
            log.append(payload(i)).unwrap();
        }
        assert!(
            list_archive_seqs(&active).unwrap().is_empty(),
            "nothing rotated"
        );
        assert!(log.position().1 > 2000, "past the cap");
        assert!(log.rotation_owed());
        // still refused: owed, nothing sealed (the lines still go on)
        let len = fs::metadata(&active).unwrap().len();
        assert!(log.rotate_owed().is_err());
        assert!(log.rotation_owed());
        assert_eq!(fs::metadata(&active).unwrap().len(), len, "nothing sealed");
        log.append(payload(99)).unwrap();
        // the thread that may
        prot.0.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(log.rotate_owed().unwrap());
        assert!(!log.rotation_owed());
        assert!(!log.rotate_owed().unwrap(), "nothing owed");
        for i in 20..25 {
            log.append(payload(i)).unwrap();
        }
        drop(log);
        assert_eq!(list_archive_seqs(&active).unwrap(), [1]);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(r.as_ref().is_ok_and(|r| r.total_records == 26), "{r:?}");
        assert_eq!(
            fs::read_to_string(archive_path(&active, 1))
                .unwrap()
                .lines()
                .filter(|l| !l.contains("\"rotate\""))
                .count(),
            21
        );
    }

    /// An owed rotation whose active file is found empty when the thread
    /// that may rotate comes (emptied under the writer, read again after a
    /// failed write) seals nothing: no archive of a terminator alone.
    #[test]
    fn an_owed_rotation_of_an_emptied_file_seals_nothing() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let prot = std::sync::Arc::new(NoDanceAfter(std::sync::atomic::AtomicBool::new(false)));
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            FaultyKey(key_at(&kp)),
            cfg(2000, 50),
            prot.clone(),
        )
        .unwrap();
        prot.0.store(true, std::sync::atomic::Ordering::Relaxed);
        for i in 0..10 {
            log.append(payload(i)).unwrap();
        }
        assert!(log.rotation_owed());
        fs::write(&active, b"").unwrap();
        host::inject(Fault::ShortWrite {
            prefix: b"{\"ts\"",
            keep: 0,
        });
        assert!(log.append(payload(10)).is_err());
        prot.0.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(!log.rotate_owed().unwrap(), "nothing to archive");
        assert!(!log.rotation_owed());
        assert!(list_archive_seqs(&active).unwrap().is_empty());
    }

    /// A seal whose rename failed is a rotation owed too: the thread that
    /// may rotate (woken by it) finishes it, and the next line goes on.
    #[test]
    fn a_seal_waiting_for_its_rename_is_owed() {
        struct FailSecond(std::sync::atomic::AtomicU32);
        impl ProtectionManager for FailSecond {
            fn with_mutable_dir(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
                let n = self.0.load(std::sync::atomic::Ordering::SeqCst);
                if n > 0 {
                    self.0.store(n - 1, std::sync::atomic::Ordering::SeqCst);
                    if n == 1 {
                        return Err(anyhow!("simulated dance failure"));
                    }
                }
                f()
            }
            fn register_active(&self, _path: &Path) -> Result<()> {
                Ok(())
            }
        }
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let pk = key_at(&kp).verifying_key();
        let prot = std::sync::Arc::new(FailSecond(std::sync::atomic::AtomicU32::new(0)));
        let mut log = open_log_with(&active, &kp, 2000, prot.clone());
        let mut i = 0;
        while log.active_bytes + 400 < 2000 {
            log.append(payload(i)).unwrap();
            i += 1;
        }
        assert!(!log.rotation_owed());
        prot.0.store(2, std::sync::atomic::Ordering::SeqCst);
        assert!(log.append(payload(i)).is_err(), "sealed, not renamed");
        assert!(log.rotation_owed(), "the seal's rename is owed");
        assert!(log.rotate_owed().unwrap());
        assert!(!log.rotation_owed());
        log.append(payload(i + 1)).unwrap();
        drop(log);
        assert_eq!(list_archive_seqs(&active).unwrap(), [1]);
        let r = verify_log_set::<TestPayload>(&active, &pk);
        assert!(r.as_ref().is_ok_and(|r| r.total_records == i + 1), "{r:?}");
    }

    /// A protection that counts its lifts and refuses them all.
    struct CountedRefusal(std::sync::atomic::AtomicU32);

    impl ProtectionManager for CountedRefusal {
        fn with_mutable_dir(&self, _f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(anyhow!("lifting immutability: Operation not permitted"))
        }
        fn register_active(&self, _path: &Path) -> Result<()> {
            Ok(())
        }
    }

    /// The CI's privileged run (lot 296): the protection lifts the state
    /// directory whatever directory a log is in, and the open now makes the
    /// manifest — a test agent, its logs in a directory of its own, lifted
    /// the installed agent's state directory at every start. A directory
    /// that takes a new name gets the manifest without any lift.
    #[test]
    fn a_manifest_the_directory_takes_needs_no_lift() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let prot = std::sync::Arc::new(CountedRefusal(std::sync::atomic::AtomicU32::new(0)));
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key_at(&kp),
            cfg(1 << 30, 50),
            prot.clone(),
        )
        .unwrap();
        assert!(manifest_path_for(&active).is_file(), "made at the open");
        log.append(payload(0)).unwrap();
        log.checkpoint().unwrap();
        drop(log);
        assert_eq!(
            prot.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no lift"
        );
        assert_eq!(manifest_events(&active).len(), 1, "the checkpoint");
    }

    // ── Lot 319 (external bug hunt, third edition: the partials 28, 10) ──

    /// The terminator a rotation that crashed after its seal left at the
    /// end of the active file: chained off `tail`, naming `this_seq`.
    fn seal_by_hand(active: &Path, kp: &Path, tail: &str, this_seq: u64) {
        let term = TerminatorLine::sealed(
            RotateTerminator {
                fmt_ver: CHAINLOG_FMT_V3,
                this_seq,
                next_seq: this_seq + 1,
                record_count: 3,
                bytes: 0,
            },
            &key_at(kp),
            tail,
            TestPayload::KIND,
            &SystemClock,
        )
        .unwrap();
        append_raw(active, to_jsonl(&term).unwrap().as_bytes());
    }

    fn foreign_rows(active: &Path) -> Vec<(u64, String, u64)> {
        manifest_events(active)
            .into_iter()
            .filter_map(|e| match e {
                ManifestEvent::ForeignArchive {
                    seq,
                    entry_type,
                    bytes,
                } => Some((seq, entry_type, bytes)),
                _ => None,
            })
            .collect()
    }

    /// BUG28 (the partial left by lot 298): the probe before the seal skips
    /// the slots foreign entries hold (here 1, and 2 it jumps past), the
    /// process dies between the seal and the rename. The next open finishes
    /// the rotation (`complete_interrupted_rotation`) — and the skipped
    /// slots went unsaid: the probe's list died with the process. The open
    /// sounds the slots between the last `Rotated` row and the sealed one
    /// again: each foreign entry gets its `ForeignArchive` row, once.
    #[test]
    fn interrupted_rotation_attests_skipped_foreign_slots() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let tail = {
            let mut log = open_log(&active, &kp, 1 << 30);
            for i in 0..3 {
                log.append(payload(i)).unwrap();
            }
            log.last_hash().to_string()
        };
        // the crashed writer's probe: 1 taken, the next candidate past
        // every archive name (2) is 3 — sealed as 3, then the crash
        fs::write(archive_path(&active, 1), b"foreign\n").unwrap();
        fs::create_dir(archive_path(&active, 2)).unwrap();
        seal_by_hand(&active, &kp, &tail, 3);
        let mut log = open_log(&active, &kp, 1 << 30);
        log.append(payload(3)).unwrap();
        drop(log);
        assert_eq!(
            list_archive_seqs(&active).unwrap(),
            vec![1, 2, 3],
            "premise: the rotation finished into 3"
        );
        assert_eq!(data_lines(&archive_path(&active, 3)), 3);
        let rows = foreign_rows(&active);
        assert_eq!(
            rows.iter()
                .map(|(s, k, _)| (*s, k.as_str()))
                .collect::<Vec<_>>(),
            vec![(1, "file"), (2, "dir")],
            "each foreign slot below the sealed one is attested, once"
        );
        assert_eq!(rows[0].2, 8, "the file's size");
        // a later open (nothing interrupted) says nothing again
        let mut log = open_log(&active, &kp, 1 << 30);
        log.append(payload(4)).unwrap();
        drop(log);
        assert_eq!(foreign_rows(&active).len(), 2);
    }

    /// Lot 319: the slots below the last `Rotated` row are this log's own
    /// archives — the completion attests only the foreign entry past it.
    /// And a genuine archive whose `Rotated` row is not in the manifest (the
    /// row failed: BUG-030's degrade; here the manifest is gone) is not
    /// taken for a foreign entry: its terminator is this log's.
    #[test]
    fn interrupted_rotation_attests_no_archive_of_its_own() {
        for manifest_lost in [false, true] {
            let dir = TempDir::new().unwrap();
            let active = dir.path().join("test.jsonl");
            let kp = dir.path().join("key");
            let tail = {
                let mut log = open_log(&active, &kp, 2000);
                let i = rotate_until(&mut log, &active, 1, 0);
                // the next file stays under the cap
                for n in i..i + 2 {
                    log.append(payload(n)).unwrap();
                }
                log.last_hash().to_string()
            };
            assert_eq!(list_archive_seqs(&active).unwrap(), vec![1], "premise");
            fs::write(archive_path(&active, 2), b"foreign\n").unwrap();
            seal_by_hand(&active, &kp, &tail, 3);
            if manifest_lost {
                fs::remove_file(manifest_path_for(&active)).unwrap();
            }
            let mut log = open_log(&active, &kp, 1 << 30);
            log.append(payload(99)).unwrap();
            drop(log);
            assert_eq!(list_archive_seqs(&active).unwrap(), vec![1, 2, 3]);
            assert_eq!(
                foreign_rows(&active),
                vec![(2, "file".to_string(), 8)],
                "manifest lost: {manifest_lost}"
            );
        }
    }

    /// Lot 319 (mini-hunt, a variant of BUG28 without a crash): the probe
    /// skips the slot it finds taken and then jumps past every archive name
    /// on disk; a foreign entry it jumped over (here 4) got no
    /// `ForeignArchive` row — only the one it met (1) did.
    #[test]
    fn a_rotation_attests_the_foreign_slots_it_jumps_over() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let mut log = open_log(&active, &kp, 2000);
        fs::write(archive_path(&active, 1), b"foreign\n").unwrap(); // after the open
        fs::create_dir(archive_path(&active, 4)).unwrap();
        rotate_until(&mut log, &active, 3, 0);
        drop(log);
        assert_eq!(list_archive_seqs(&active).unwrap(), vec![1, 4, 5]);
        let rows: Vec<(u64, String)> = foreign_rows(&active)
            .into_iter()
            .map(|(s, k, _)| (s, k))
            .collect();
        assert_eq!(
            rows,
            vec![(1, "file".to_string()), (4, "dir".to_string())],
            "both foreign slots below the sealed one, once each"
        );
    }

    /// An archive that cannot be removed (`chattr +i`, a read-only
    /// filesystem), as a protection: while `on`, its release of archive
    /// `seq` swaps it for a directory that is not empty (the removal then
    /// fails), and the next dance swaps the archive back — a regular archive
    /// again at every pass, unlike [`SwapOnRelease`].
    struct Stuck {
        active: PathBuf,
        seq: u64,
        on: std::sync::atomic::AtomicBool,
    }

    impl Stuck {
        fn aside(&self) -> PathBuf {
            self.active.with_file_name("aside")
        }
    }

    impl ProtectionManager for Stuck {
        fn with_mutable_dir(&self, f: &mut dyn FnMut() -> Result<()>) -> Result<()> {
            let held = archive_path(&self.active, self.seq);
            if held.is_dir() {
                fs::remove_dir_all(&held)?;
                fs::rename(self.aside(), &held)?;
            }
            f()
        }
        fn register_active(&self, _path: &Path) -> Result<()> {
            Ok(())
        }
        fn release(&self, path: &Path) -> Result<()> {
            if self.on.load(std::sync::atomic::Ordering::SeqCst)
                && path == archive_path(&self.active, self.seq)
            {
                fs::rename(path, self.aside())?;
                fs::create_dir(path)?;
                fs::write(path.join("x"), b"x")?;
            }
            Ok(())
        }
    }

    /// BUG10 (the partial left by lot 296): an archive past the retention
    /// that cannot be removed stops every eviction pass — by design: the
    /// newer ones past it would leave a gap — and that was an `error!` at
    /// each rotation alone, while the disk use grew. The writer now says
    /// it: the host hears of the stall (the agent: a degradation in
    /// `nn-admin status`, signed in the audit chain), once, and of its end.
    #[test]
    fn a_stalled_retention_is_told_to_the_host_and_so_is_its_end() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let mut log = open_log(&active, &kp, 300);
        let mut i = rotate_until(&mut log, &active, 3, 0);
        drop(log);
        let stuck = std::sync::Arc::new(Stuck {
            active: active.clone(),
            seq: 2,
            on: std::sync::atomic::AtomicBool::new(true),
        });
        let mut log = RotatingChainLog::<TestPayload, _>::open(
            &active,
            key_at(&kp),
            cfg(300, 1),
            stuck.clone(),
        )
        .unwrap();
        let mut rotate_to = |log: &mut RotatingChainLog<TestPayload, TestKey>, seq: u64| {
            let from = i;
            while !archive_path(&active, seq).exists() {
                log.append(payload(i)).unwrap();
                i += 1;
                assert!(i < from + 100);
            }
        };
        crate::chain_host::testing::stalls::take(&active);
        assert!(log.retention_stalled().is_none(), "nothing yet");
        rotate_to(&mut log, 4);
        assert!(
            archive_path(&active, 3).is_file() && !archive_path(&active, 1).exists(),
            "premise: the pass removed 1 and stopped at 2"
        );
        let why = log
            .retention_stalled()
            .expect("the writer knows its retention stalled")
            .to_string();
        assert!(
            why.contains("archive 2") && !why.contains(dir.path().to_str().unwrap()),
            "the archive, no path: {why}"
        );
        assert_eq!(
            crate::chain_host::testing::stalls::take(&active),
            vec![Some(why.clone())],
            "the host is told"
        );
        // the next pass stops at 2 again: the same stall, told once
        rotate_to(&mut log, 5);
        assert!(archive_path(&active, 3).is_file(), "stopped again");
        assert_eq!(log.retention_stalled(), Some(why.as_str()));
        assert!(crate::chain_host::testing::stalls::take(&active).is_empty());
        // the archive can be removed again: the pass runs, the stall ends
        stuck.on.store(false, std::sync::atomic::Ordering::SeqCst);
        rotate_to(&mut log, 6);
        assert!(log.retention_stalled().is_none());
        assert_eq!(
            crate::chain_host::testing::stalls::take(&active),
            vec![None],
            "the end is told too"
        );
        assert_eq!(list_archive_seqs(&active).unwrap(), vec![6]);
        drop(log);
        // a reopened writer knows nothing of the past stall: it tells
        // nothing until its own pass
        let log = open_log(&active, &kp, 300);
        assert!(log.retention_stalled().is_none());
        assert!(crate::chain_host::testing::stalls::take(&active).is_empty());
    }

    /// Lot 319: the listing of the archives failing (the directory cannot be
    /// read) is a stalled retention too, said without a path.
    #[test]
    fn a_failed_listing_is_a_stall_without_a_path() {
        let e = anyhow!(std::io::Error::from_raw_os_error(13)).context("read_dir /some/where");
        let why = stall_reason(None, &e);
        assert!(why.contains("could not be listed"), "{why}");
        assert!(!why.contains("/some/where"), "{why}");
        let why = stall_reason(Some(7), &e);
        assert!(
            why.contains("archive 7") && !why.contains("/some/where"),
            "{why}"
        );
    }

    /// Lot 319 (the mini-hunt of BUG28's partial): a foreign entry planted
    /// at the next archive name while the log was closed: the open takes
    /// the next seq past it, no rotation probes it, and it went unsaid. The
    /// open attests it, once; a later open, nothing more.
    #[test]
    fn a_foreign_slot_planted_while_the_log_was_closed_is_attested_at_open() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let mut log = open_log(&active, &kp, 2000);
        rotate_until(&mut log, &active, 1, 0);
        drop(log);
        fs::write(archive_path(&active, 2), b"foreign\n").unwrap();
        fs::create_dir(archive_path(&active, 3)).unwrap();
        for _ in 0..2 {
            let mut log = open_log(&active, &kp, 2000);
            log.append(payload(500)).unwrap();
            drop(log);
            let rows: Vec<(u64, String)> = foreign_rows(&active)
                .into_iter()
                .map(|(s, k, _)| (s, k))
                .collect();
            assert_eq!(
                rows,
                vec![(2, "file".to_string()), (3, "dir".to_string())],
                "attested once, archive 1 (its own) not"
            );
        }
    }

    /// Lot 319 (the mini-hunt of BUG06's partial): the backdated head in an
    /// ARCHIVE, the archive before it newer: read on there too.
    #[test]
    fn a_backdated_archive_head_with_a_newer_older_archive_reads_on() {
        use crate::chain_tail::{TailQuery, read_chain_tail};
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("log.jsonl");
        let line = |ts: &str, n: u64| format!("{{\"ts\":\"{ts}\",\"n\":{n}}}\n");
        fs::write(
            archive_path(&active, 1),
            line("2026-11-10T08:00:01.000000Z", 1),
        )
        .unwrap();
        fs::write(
            archive_path(&active, 2),
            [
                line("2025-01-01T00:00:00.000000Z", 99),
                line("2026-11-10T08:00:02.000000Z", 2),
            ]
            .concat(),
        )
        .unwrap();
        fs::write(&active, line("2026-11-10T08:00:03.000000Z", 3)).unwrap();
        let t = read_chain_tail::<PortableHost>(
            &active,
            &TailQuery {
                since: Some("2026-11-10T08:00:00"),
                keep: None,
                soft_cap: 1 << 20,
                max_rows: usize::MAX,
            },
        );
        let ns: Vec<u64> = t
            .jsonl
            .lines()
            .map(|l| {
                serde_json::from_str::<serde_json::Value>(l).unwrap()["n"]
                    .as_u64()
                    .unwrap()
            })
            .collect();
        assert_eq!((ns, t.truncated), (vec![3, 2, 1], true));
    }

    /// Lot 319: the completion sounds the slots from the last `Rotated`
    /// row on — a foreign entry below it (here one put in the place of
    /// archive 1, a rewrite the verifier reports) is not a slot this
    /// rotation skipped, and gets no `ForeignArchive` row from it.
    #[test]
    fn a_foreign_entry_below_the_last_rotation_is_not_the_completion_s() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let tail = {
            let mut log = open_log(&active, &kp, 2000);
            let i = rotate_until(&mut log, &active, 2, 0);
            for n in i..i + 2 {
                log.append(payload(n)).unwrap();
            }
            log.last_hash().to_string()
        };
        fs::remove_file(archive_path(&active, 1)).unwrap();
        fs::write(archive_path(&active, 1), b"foreign\n").unwrap();
        seal_by_hand(&active, &kp, &tail, 3);
        let mut log = open_log(&active, &kp, 1 << 30);
        log.append(payload(99)).unwrap();
        drop(log);
        assert_eq!(list_archive_seqs(&active).unwrap(), vec![1, 2, 3]);
        assert!(
            foreign_rows(&active).is_empty(),
            "{:?}",
            foreign_rows(&active)
        );
    }

    /// Lot 319: one pass attests at most [`MAX_FOREIGN_ATTESTED`] foreign
    /// entries (an ERROR says how many more): root planting names by the
    /// thousand does not grow the manifest by as many rows at every start.
    #[test]
    fn foreign_entries_past_the_bound_are_not_all_attested() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let mut log = open_log(&active, &kp, 2000);
        log.append(payload(0)).unwrap();
        drop(log);
        for seq in 1..=(MAX_FOREIGN_ATTESTED as u64 + 6) {
            fs::create_dir(archive_path(&active, seq)).unwrap();
        }
        let mut log = open_log(&active, &kp, 2000);
        log.append(payload(1)).unwrap();
        drop(log);
        assert_eq!(foreign_rows(&active).len(), MAX_FOREIGN_ATTESTED);
    }

    /// Lot 319: archives sealed before the agent's key was regenerated are
    /// the log's own (their signatures `chain verify` reports), not names
    /// planted in a slot: the open attests none of them as foreign. A
    /// planted file is still one.
    #[test]
    fn archives_of_an_earlier_key_are_not_foreign() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let old_key = dir.path().join("old-key");
        let mut log = open_log(&active, &old_key, 2000);
        rotate_until(&mut log, &active, 2, 0);
        drop(log);
        fs::write(archive_path(&active, 3), b"foreign\n").unwrap();
        let new_key = dir.path().join("new-key");
        let mut log = open_log(&active, &new_key, 2000);
        log.append(payload(900)).unwrap();
        drop(log);
        let rows: Vec<u64> = foreign_rows(&active)
            .into_iter()
            .map(|(s, _, _)| s)
            .collect();
        assert_eq!(rows, vec![3], "only the planted file");
    }

    /// Lot 319: an archive is the log's own at its own seq only — a genuine
    /// archive copied into another slot (a replay planted while the log was
    /// closed) names another seq in its terminator, and is foreign there.
    #[test]
    fn a_copy_of_an_archive_in_another_slot_is_foreign() {
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let mut log = open_log(&active, &kp, 2000);
        rotate_until(&mut log, &active, 1, 0);
        drop(log);
        fs::copy(archive_path(&active, 1), archive_path(&active, 2)).unwrap();
        let mut log = open_log(&active, &kp, 2000);
        log.append(payload(900)).unwrap();
        drop(log);
        let rows: Vec<(u64, String)> = foreign_rows(&active)
            .into_iter()
            .map(|(s, k, _)| (s, k))
            .collect();
        assert_eq!(rows, vec![(2, "file".to_string())]);
    }

    /// The review of #544 (F1, a regression against `main`): root plants at
    /// the next archive name a file ending in a rotation terminator for that
    /// seq — its hash recomputes (the pre-image is public), signed with any
    /// key. The rotation's probe took it for an archive sealed under an
    /// earlier key and attested nothing; `main` attested every taken slot
    /// from `next_seq` up. Every name in the probe's range is foreign; at
    /// the open, above a `Rotated` row this key verifies, such a terminator
    /// is foreign too.
    #[test]
    fn a_forged_terminator_at_the_next_slot_is_foreign() {
        fn forged(active: &Path, other: &Path, seq: u64) {
            let term = TerminatorLine::sealed(
                RotateTerminator {
                    fmt_ver: CHAINLOG_FMT_V3,
                    this_seq: seq,
                    next_seq: seq + 1,
                    record_count: 0,
                    bytes: 0,
                },
                &key_at(other),
                GENESIS_PREV_HASH,
                TestPayload::KIND,
                &SystemClock,
            )
            .unwrap();
            fs::write(archive_path(active, seq), to_jsonl(&term).unwrap()).unwrap();
        }
        // the probe: planted while the log is open
        let dir = TempDir::new().unwrap();
        let active = dir.path().join("test.jsonl");
        let kp = dir.path().join("key");
        let other = dir.path().join("other-key");
        let mut log = open_log(&active, &kp, 2000);
        forged(&active, &other, 1);
        rotate_until(&mut log, &active, 2, 0);
        drop(log);
        assert_eq!(list_archive_seqs(&active).unwrap(), vec![1, 2]);
        let rows: Vec<u64> = foreign_rows(&active)
            .into_iter()
            .map(|(s, _, _)| s)
            .collect();
        assert_eq!(rows, vec![1], "the forged slot is attested by the rotation");
        // the open: planted while the log is closed, above a verified
        // `Rotated` row
        forged(&active, &other, 3);
        let mut log = open_log(&active, &kp, 2000);
        log.append(payload(900)).unwrap();
        drop(log);
        let rows: Vec<u64> = foreign_rows(&active)
            .into_iter()
            .map(|(s, _, _)| s)
            .collect();
        assert_eq!(rows, vec![1, 3], "and at the open");
    }

    /// The review of #544 (F5, its cheap part): the fsync after a cut fails.
    /// The cut is made; it is returned all the same — dropped with the
    /// error, the next look found a whole file and the cut was never signed.
    #[test]
    fn a_cut_whose_fsync_failed_is_still_returned_for_its_attestation() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("flat.jsonl");
        fs::write(&p, b"{\"n\":1}\n{\"n\":").unwrap();
        host::fail_next_sync();
        let r = repair_torn_tail::<host::FaultyHost>(&p, parses).unwrap();
        assert!(
            matches!(
                r,
                Some(TailRepair::Truncated {
                    kept_len: 8,
                    dropped_len: 5,
                    ..
                })
            ),
            "{r:?}"
        );
        assert_eq!(fs::read(&p).unwrap(), b"{\"n\":1}\n");
        // a whole last line without its newline: closed, returned too
        fs::write(&p, b"{\"n\":1}\n{\"n\":2}").unwrap();
        host::fail_next_sync();
        let r = repair_torn_tail::<host::FaultyHost>(&p, parses).unwrap();
        assert_eq!(r, Some(TailRepair::Terminated));
        assert_eq!(fs::read(&p).unwrap(), b"{\"n\":1}\n{\"n\":2}\n");
    }
}
