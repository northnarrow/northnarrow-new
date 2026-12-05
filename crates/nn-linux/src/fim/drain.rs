//! Tappa 9 (C4) — FIM drift drain loop + path resolve + diff +
//! `Event::Fim` emit.
//!
//! Bridges C2's kernel-side `FS_FIM_EVENTS` ringbuf to the
//! agent's existing `Event` channel that the decision engine
//! consumes. Per design §6.3 + §6.5:
//!
//! 1. Drain `FS_FIM_EVENTS` via aya's `RingBuf::poll` (the
//!    pattern matches `sensors::multiplexer::pump`).
//! 2. Decode each `FimDriftRaw` (C1 wire type).
//! 3. Resolve `(target_dev, target_ino)` → absolute path via
//!    the userland [`InodePathMap`] populated by C7 deploy
//!    bootstrap (this commit ships the map type + lookup; C7
//!    wires the populator).
//! 4. Re-hash the file (C3 [`crate::fim::baseline::compute_baseline`])
//!    and diff against the BaselineDb's last entry for the
//!    path.
//! 5. If the SHA actually differs, the drift is REAL. Apply
//!    the §6.5 hierarchical token-bucket rate-limiter to drift
//!    written in a package transaction (review 76: only there; any
//!    other writer always reaches the rules), then:
//!    - **Always** append a [`FimDriftEntry`] to
//!      `/var/lib/northnarrow/fim_drift.jsonl` (evidence
//!      preservation is non-negotiable — Q4 lock-in).
//!    - **Only** emit `Event::Fim(FimEvent)` to the decision
//!      engine when the bucket has tokens.
//!    - Suppressed events get
//!      `decision_engine_skipped: true` + `skip_reason:
//!      "rate_limit:tier_<X>"` on the persisted entry.
//!
//! ## What this commit (C4) ships
//!
//! - [`Event::Fim(FimEvent)`] wire variant (in
//!   `common/src/model.rs` — pure additive, the bus accepts
//!   the new variant alongside ProcessSpawn / FsProtectDenial
//!   / etc).
//! - [`InodePathMap`] — userland (dev, ino) → path resolver.
//! - [`FimDriftEntry`] — on-disk JSONL row for
//!   `fim_drift.jsonl`, with the §6.5 `decision_engine_skipped`
//!   and `skip_reason` fields (#[serde(default)] for
//!   forward-compat).
//! - [`FimDriftDb`] — chained writer mirroring
//!   [`crate::fim::baseline::BaselineDb`] + the B1 audit-log
//!   shape.
//! - [`DriftClassifier`] — provisional severity from
//!   `FimOp` + path heuristic. C5's rule engine may upgrade
//!   the severity later; the drain only needs the tier to
//!   pick a token bucket.
//! - [`DriftRateLimiter`] — hierarchical token-bucket per
//!   severity tier (Q4 resolution: 100/min Medium, 50/min
//!   High, **NO LIMIT Critical**). C5 may refine to per-rule
//!   if needed; per-tier is a strict subset that doesn't lose
//!   correctness.
//! - [`process_drift`] — pure (non-async) function that
//!   handles ONE `FimDriftRaw` end-to-end. Testable without a
//!   real ringbuf. The async drain loop is a thin shell
//!   around it.
//! - [`drain_loop`] — async tokio task draining the ringbuf,
//!   mirroring `sensors/multiplexer.rs::pump`. Not unit-
//!   tested in this commit (deferred to C8 privileged e2e);
//!   the pure logic in `process_drift` is the test surface.
//!
//! ## What this commit (C4) does NOT ship
//!
//! - **No agent-boot wiring.** C7 deploy bootstrap spawns the
//!   `drain_loop` tokio task alongside the existing sensor
//!   pumps + populates the InodePathMap from the BaselineDb.
//! - **No per-rule severity** in `DriftRateLimiter`. Per-tier
//!   ships in C4; per-rule (if C5 needs it) is a small
//!   refinement on the existing bucket layer.

use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use common::wire::{
    FIM_CHILD_NAME_LEN, FIM_CHILD_TRUNCATED, FIM_RENAME_DEST_LEAF, FIM_RENAME_REPLACED,
    FIM_RENAMED_AWAY, FIM_SETATTR_SIZE, FIM_WRITE_APPEND_ONLY, FIM_WRITE_ONE_WRITER,
    FIM_WRITE_TRUNCATED_BY_ANOTHER, FimDriftRaw, FimLinkRaw, InodeKey,
};
use nn_model::Event;
use nn_model::telemetry::{FileAttrChange, FimEvent, FimOp};
use serde::{Deserialize, Serialize};

use crate::posture::lineage::AuthSessionTracker;
// The drain's synchronous work (hashing, the drift log, `/proc` reads)
// runs where it does not hold up the runtime's other tasks.
use crate::runtime::off_the_runtime;
use tracing::{debug, info, warn};

use crate::audit::AgentSigningKey;
use crate::fim::attach::{WatchedPathsHandle, key_for_path};
use crate::fim::baseline::{BaselineCache, BaselineEntry, compute_baseline};

// BUG-026: production now uses the chainlog core; the legacy-v1
// `build_signed_drift_entry` / `compute_entry_hash` (kept only so the
// byte-compat gate can mint a real legacy line) are `#[cfg(test)]`, so
// their imports are gated to test builds.
#[cfg(test)]
use crate::audit::GENESIS_PREV_HASH;
#[cfg(test)]
use base64::{Engine, engine::general_purpose::STANDARD as B64};
#[cfg(test)]
use sha2::{Digest, Sha256};

/// Default location of the chained drift log. Lives alongside
/// the baseline DB so the Tappa 7 task 5 FS-LSM protection +
/// §6.5 PROTECTED_PIDS caller exemption naturally cover it
/// once C7 adds it to the state directory's protected-files
/// list.
pub const DEFAULT_DRIFT_LOG_PATH: &str = "/var/lib/northnarrow/fim_drift.jsonl";

// BUG-012 (v2): the v1 `FIM_OPENED_SUPPRESS_PATHS` 4-path allowlist
// was removed here. A read (`FimOp::Opened`) is never an integrity
// drift regardless of path, so suppression is now op-level in
// `process_drift` (drop every non-credential `Opened`; forward
// credential-path `Opened` silently to the rule engine). The
// credential predicate lives in `fim::rules::is_credential_path`,
// derived from the NN-L-FIM-011..017 rule fragment lists.

// ── userland inode → path map ──────────────────────────────────────

/// External audit NN-AUD-120 (FIMP-008): why an inode is watched. Only a
/// runtime child is ever evicted; the others are what the operator
/// configured or deployed, and a full map must not cost them their watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchClass {
    /// A file dropped into a watched directory, enrolled at runtime
    /// (BUG-022). At most [`RUNTIME_CHILD_CAP`]; the oldest makes room.
    RuntimeChild,
    /// A link or the final target behind a symlinked watched path,
    /// named by that path (NN-AUD-122).
    ChainHop,
    /// A canary decoy (DEC-001).
    Decoy,
    /// A path of the watch list — at boot, re-baselined, or back after a
    /// rename — or one of the agent's control-surface baits.
    Configured,
    /// Lot 370 (F10-3): the nearest directory there of a path of the list
    /// absent at the start (`/etc` for `/etc/ld.so.preload`), watched only
    /// for that path's creation: the record of it names its writer. Every
    /// other record of the directory — an ordinary file created in `/etc`,
    /// a listing — is dropped unread: no event, no drift row, nothing
    /// enrolled.
    AwaitParent,
}

impl WatchClass {
    /// Which class keeps an inode claimed twice: a runtime child never
    /// takes over a hop, a hop never takes over a configured path or a
    /// decoy.
    fn rank(self) -> u8 {
        match self {
            Self::RuntimeChild => 0,
            // lot 370: never taken over by a runtime child (a directory
            // created in a watched one), never taking over a path
            Self::ChainHop | Self::AwaitParent => 1,
            Self::Decoy | Self::Configured => 2,
        }
    }
}

/// External audit NN-AUD-120 (FIMP-008): the most runtime children watched
/// at once — half of `WATCHED_PATHS`, the rest kept for the configured
/// paths, the symlink hops, the decoys and the re-baselines. Every new
/// child of a watched directory used to take a slot for good (a lost
/// Deleted event, a directory removed with its files), and a full map
/// refused even a canary decoy with only a WARN.
pub const RUNTIME_CHILD_CAP: usize = crate::fim::attach::WATCHED_PATHS_CAPACITY / 2;

/// Userland `(dev, ino)` → absolute path resolver. Populated at boot from
/// the watch list ([`crate::fim::attach::populate_watched_paths`]) and at
/// runtime by the drain (children of watched directories, renames,
/// re-baselines) and the canaries; consulted by [`process_drift`] to turn
/// a kernel-side `FimDriftRaw` into a userland [`FimEvent`] with an
/// absolute path. Each inode carries its [`WatchClass`]; runtime children
/// are kept within a cap, oldest out first.
#[derive(Debug)]
pub struct InodePathMap {
    inner: parking_lot::RwLock<PathMapInner>,
    child_cap: usize,
    /// External audit NN-AUD-120: the signed audit log a full watch set is
    /// recorded in ([`note_watch_pressure`]), bound by the start
    /// ([`Self::bind_audit_log`]; R11c, lab PR 264: it was a process-wide
    /// static a setter filled, `set_audit_log`).
    audit: crate::late_audit::LateAudit,
    /// The canaries' inodes whose READ opens this drain forwards to the
    /// rules ([`Self::read_forward`]; R11c, lab PR 264: the canary indexes
    /// publish into it, it was a process-wide set).
    read_forward: crate::canary::read_forward::ReadForward,
    /// The drain's retry queues (`DrainQueues`): this map's, as the entries
    /// they hold are settled against it (R11c, lab PR 264: they were a
    /// process-wide static, and a thread-local one under test).
    queues: parking_lot::Mutex<DrainQueues>,
}

#[derive(Debug, Default)]
struct PathMapInner {
    entries: HashMap<InodeKey, Watched>,
    /// Runtime children, oldest first. A key removed or re-classed since
    /// stays until it reaches the front (skipped there) or a compaction.
    children: std::collections::VecDeque<InodeKey>,
    child_count: usize,
    /// External audit NN-AUD-122: the hop inodes watched behind each
    /// symlinked path.
    chains: HashMap<String, Vec<InodeKey>>,
    /// Lot 340: the size of each watched file as the drain last read its
    /// content ([`InodePathMap::last_size`]); dropped with its entry. Lot 350:
    /// with the content's SHA-256 that read found ([`LastRead`]).
    sizes: HashMap<InodeKey, LastRead>,
    /// The review of #554 (F1): the writer (pid) of the last size setattr's
    /// record of each watched file since the file's last other `Modified`
    /// record ([`InodePathMap::note_truncation`]); dropped with its entry.
    truncations: HashMap<InodeKey, u32>,
}

/// Lot 350 (F2-1): the drain's last read of a watched file — its size and,
/// for a read of its content, the content's SHA-256 (`None`: the size the
/// file had when it was watched, read without its content).
#[derive(Debug, Clone, PartialEq, Eq)]
struct LastRead {
    size: u64,
    sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct Watched {
    path: String,
    class: WatchClass,
}

impl PathMapInner {
    /// Take the oldest runtime child other than `except` out of the map.
    fn take_oldest_child(&mut self, except: Option<InodeKey>) -> Option<(InodeKey, String)> {
        let mut i = 0;
        while i < self.children.len() {
            let k = self.children[i];
            let live =
                matches!(self.entries.get(&k), Some(w) if w.class == WatchClass::RuntimeChild);
            if !live {
                self.children.remove(i);
                continue;
            }
            if Some(k) == except {
                i += 1;
                continue;
            }
            self.children.remove(i);
            let w = self.entries.remove(&k)?;
            self.sizes.remove(&k);
            self.truncations.remove(&k);
            self.child_count -= 1;
            return Some((k, w.path));
        }
        None
    }

    /// Drop the queue's dead and repeated keys once it is twice the cap.
    fn compact_children(&mut self, cap: usize) {
        if self.children.len() <= 2 * cap.max(16) {
            return;
        }
        let entries = &self.entries;
        let mut seen = std::collections::HashSet::new();
        self.children.retain(|k| {
            matches!(entries.get(k), Some(w) if w.class == WatchClass::RuntimeChild)
                && seen.insert(*k)
        });
    }
}

impl Default for InodePathMap {
    fn default() -> Self {
        Self::with_child_cap(RUNTIME_CHILD_CAP)
    }
}

impl InodePathMap {
    /// Empty map, with the [`RUNTIME_CHILD_CAP`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Empty map holding at most `child_cap` runtime children.
    pub fn with_child_cap(child_cap: usize) -> Self {
        Self {
            inner: parking_lot::RwLock::new(PathMapInner::default()),
            child_cap,
            audit: crate::late_audit::LateAudit::new(),
            read_forward: crate::canary::read_forward::ReadForward::new(),
            queues: parking_lot::Mutex::new(DrainQueues::new()),
        }
    }

    /// The canaries' inodes whose reads this drain forwards: the set the
    /// start gives the canary indexes, which publish into it.
    pub fn read_forward(&self) -> &crate::canary::read_forward::ReadForward {
        &self.read_forward
    }

    /// Hand the signed audit log to the FIM (the start, once the map is
    /// made): a full watch set is recorded there (external audit
    /// NN-AUD-120).
    pub fn bind_audit_log(&self, log: Option<crate::late_audit::AuditHandle>) {
        self.audit.bind(log);
    }

    /// Map a configured path: [`Self::insert_as`] with
    /// [`WatchClass::Configured`].
    pub fn insert(&self, key: InodeKey, path: String) {
        let _ = self.insert_as(key, path, WatchClass::Configured);
    }

    /// Map `key` to `path` as `class`. An inode already held by a class
    /// that outranks `class` keeps its path and class. Returns the runtime
    /// child evicted to keep within the cap (the caller stops the kernel
    /// watching it), if any.
    pub fn insert_as(
        &self,
        key: InodeKey,
        path: String,
        class: WatchClass,
    ) -> Option<(InodeKey, String)> {
        let mut g = self.inner.write();
        let inner = &mut *g;
        if let Some(cur) = inner.entries.get(&key).map(|w| w.class) {
            if cur.rank() > class.rank() {
                return None;
            }
            if cur == WatchClass::RuntimeChild && class != WatchClass::RuntimeChild {
                inner.child_count -= 1;
            }
            inner.entries.insert(key, Watched { path, class });
            return None;
        }
        // lot 340: a new entry for the key — a size read of an earlier file
        // at that inode is not this one's
        inner.sizes.remove(&key);
        inner.truncations.remove(&key);
        inner.entries.insert(key, Watched { path, class });
        if class != WatchClass::RuntimeChild {
            return None;
        }
        inner.child_count += 1;
        inner.children.push_back(key);
        let evicted = if inner.child_count > self.child_cap {
            inner.take_oldest_child(Some(key))
        } else {
            None
        };
        inner.compact_children(self.child_cap);
        evicted
    }

    /// Look up a path by inode key. Returns owned `String` so
    /// the read lock is dropped immediately — avoids holding a
    /// read lock across the (slow) baseline rehash that follows.
    pub fn lookup(&self, key: &InodeKey) -> Option<String> {
        self.inner.read().entries.get(key).map(|w| w.path.clone())
    }

    /// Lot 340 (the alpha's daily false positives): the size of the file
    /// `key` names as the drain last read it ([`Self::note_size`]), `None`
    /// before its first read. A drift's size is compared with it
    /// ([`process_drift`]: `FimEvent::baseline_size`), not with the start's
    /// baseline of the path only: after a rotation the path holds a new,
    /// smaller file, and every append rsyslogd made to it was a "truncation"
    /// (NN-L-FIM-005 High) until it outgrew the file rotated away.
    pub fn last_size(&self, key: &InodeKey) -> Option<u64> {
        self.inner.read().sizes.get(key).map(|r| r.size)
    }

    /// Lot 340: the drain read `size` bytes in the file `key` names (kept
    /// only for a watched inode). Lot 350: a size without its content (the
    /// file's when it was watched): no read of the content to compare with.
    pub fn note_size(&self, key: &InodeKey, size: u64) {
        self.note(key, LastRead { size, sha256: None });
    }

    /// Lot 350 (F2-1): the drain read the content of the file `key` names —
    /// `size` bytes, SHA-256 `sha256` (kept only for a watched inode).
    pub fn note_read(&self, key: &InodeKey, size: u64, sha256: &str) {
        self.note(
            key,
            LastRead {
                size,
                sha256: Some(sha256.to_string()),
            },
        );
    }

    /// Lot 350 (F2-1): the drain's last read of the content of the file
    /// `key` names ([`Self::note_read`]) found `size` bytes of SHA-256
    /// `sha256` — the same bytes as a read now. `false` before a read of its
    /// content (a size noted when it was watched compares nothing).
    pub fn read_unchanged(&self, key: &InodeKey, size: u64, sha256: &str) -> bool {
        self.inner
            .read()
            .sizes
            .get(key)
            .is_some_and(|r| r.size == size && r.sha256.as_deref() == Some(sha256))
    }

    fn note(&self, key: &InodeKey, read: LastRead) {
        let mut g = self.inner.write();
        if g.entries.contains_key(key) {
            g.sizes.insert(*key, read);
        }
    }

    /// The review of #554 (F1): the drain read the record of a size setattr
    /// (`truncate`, `ftruncate`, an `O_TRUNC` open) by process `pid` on the
    /// file `key` names (kept only for a watched inode, the last one).
    pub fn note_truncation(&self, key: &InodeKey, pid: u32) {
        let mut g = self.inner.write();
        if g.entries.contains_key(key) {
            g.truncations.insert(*key, pid);
        }
    }

    /// The review of #554 (F1): the writer of the size setattr whose record
    /// the drain read on `key` since the file's last other `Modified`
    /// record, taken: each such record answers once.
    pub fn take_truncation(&self, key: &InodeKey) -> Option<u32> {
        self.inner.write().truncations.remove(key)
    }

    /// Why `key` is watched.
    pub fn class_of(&self, key: &InodeKey) -> Option<WatchClass> {
        self.inner.read().entries.get(key).map(|w| w.class)
    }

    /// Forget an inode whose file is gone (review 57).
    pub fn remove(&self, key: &InodeKey) {
        let mut g = self.inner.write();
        g.sizes.remove(key);
        g.truncations.remove(key);
        if let Some(w) = g.entries.remove(key) {
            if w.class == WatchClass::RuntimeChild {
                g.child_count -= 1;
            }
        }
    }

    /// Every inode mapped to `path` as its own file (external audit
    /// FIMP-004: a path whose file was replaced may still hold its old
    /// inode's entry). The links and target behind a symlinked path,
    /// named by it too, are not its own (see [`Self::chain`]).
    pub fn keys_for_path(&self, path: &str) -> Vec<InodeKey> {
        self.inner
            .read()
            .entries
            .iter()
            .filter(|(_, w)| w.path == path && w.class != WatchClass::ChainHop)
            .map(|(k, _)| *k)
            .collect()
    }

    /// Take the oldest runtime child other than `except` out of the map
    /// (to make room in a full kernel map).
    pub fn evict_oldest_child(&self, except: Option<InodeKey>) -> Option<(InodeKey, String)> {
        self.inner.write().take_oldest_child(except)
    }

    /// The runtime children, for the periodic sweep of those gone.
    pub fn runtime_children(&self) -> Vec<(InodeKey, String)> {
        self.inner
            .read()
            .entries
            .iter()
            .filter(|(_, w)| w.class == WatchClass::RuntimeChild)
            .map(|(k, w)| (*k, w.path.clone()))
            .collect()
    }

    /// How many runtime children are mapped.
    pub fn child_count(&self) -> usize {
        self.inner.read().child_count
    }

    /// The most runtime children this map keeps.
    pub fn child_cap(&self) -> usize {
        self.child_cap
    }

    /// External audit NN-AUD-122: record the hop inodes watched behind
    /// `owner`.
    pub fn set_chain(&self, owner: &str, keys: Vec<InodeKey>) {
        self.inner.write().chains.insert(owner.to_string(), keys);
    }

    /// The hop inodes watched behind `owner`.
    pub fn chain(&self, owner: &str) -> Vec<InodeKey> {
        self.inner
            .read()
            .chains
            .get(owner)
            .cloned()
            .unwrap_or_default()
    }

    /// `key` is no longer behind `owner`. Another watched link still
    /// passing through it keeps it (named by that link); otherwise the
    /// entry goes and `true` tells the caller to stop the kernel watching
    /// it. Never touches an entry of another class.
    pub fn release_hop(&self, owner: &str, key: InodeKey) -> bool {
        let mut g = self.inner.write();
        if !matches!(g.entries.get(&key), Some(w) if w.class == WatchClass::ChainHop) {
            return false;
        }
        let other = g
            .chains
            .iter()
            .find(|(o, keys)| o.as_str() != owner && keys.contains(&key))
            .map(|(o, _)| o.clone());
        match other {
            Some(o) => {
                g.entries.insert(
                    key,
                    Watched {
                        path: o,
                        class: WatchClass::ChainHop,
                    },
                );
                false
            }
            None => {
                g.entries.remove(&key);
                true
            }
        }
    }

    /// Number of mapped inodes. Useful for `nn-admin fim
    /// status` (C6) summary output.
    pub fn len(&self) -> usize {
        self.inner.read().entries.len()
    }

    /// True if no inodes are mapped (fresh boot, baseline
    /// hasn't run yet).
    pub fn is_empty(&self) -> bool {
        self.inner.read().entries.is_empty()
    }
}

// ── severity tier (Q4), classifier, rate limiter ─────────────────

// R08b (lab PR 251): the drift's classification — the provisional severity
// tier, the classifier and the per-tier token bucket — is nn-core's
// (`nn_core::fim::drift`, cut verbatim; the plan's "classificazione del
// drift"), here under its names: the drain, the drift log's rows, the
// admin socket and `main.rs` are unchanged.
pub use nn_core::fim::drift::{
    DEFAULT_HIGH_PER_MIN, DEFAULT_MEDIUM_PER_MIN, DriftClassifier, DriftRateLimiter, DriftSeverity,
};

// ── on-disk drift entry (chained, signed) ──────────────────────────

/// One on-disk JSONL row in `fim_drift.jsonl`. Same chain shape
/// as Tappa 8 B1 audit log + C3 BaselineEntry. Q4 resolution
/// adds the two `decision_engine_skipped` + `skip_reason`
/// fields (#[serde(default)] for forward-compat).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimDriftEntry {
    pub ts: String,
    pub path: String,
    pub op: FimOp,
    pub baseline_sha256: Option<String>,
    pub new_sha256: Option<String>,
    pub modifier_pid: u32,
    pub modifier_uid: u32,
    pub modifier_comm: String,
    pub severity: DriftSeverity,
    /// Q4 NEW. `false` when the event flows to the decision
    /// engine; `true` when the bucket suppressed it.
    /// `#[serde(default)]` → older drift logs deserialise to
    /// `false`.
    #[serde(default)]
    pub decision_engine_skipped: bool,
    /// Q4 NEW. Populated to e.g. `"rate_limit:tier_medium"`
    /// when `decision_engine_skipped == true`; empty otherwise.
    #[serde(default)]
    pub skip_reason: String,
    pub agent_id: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub agent_sig: String,
}

/// BUG-026 migration — the `fim_drift.jsonl` DATA payload: every
/// [`FimDriftEntry`] field EXCEPT the chain framing (`prev_hash` /
/// `entry_hash` / `agent_sig`), in the SAME declaration order. A
/// [`crate::chainlog::ChainLine<FimDriftPayload>`] with `fmt_ver = None`
/// therefore serialises BYTE-FOR-BYTE identically to a legacy v1
/// `FimDriftEntry`, so an existing on-disk `fim_drift.jsonl` still
/// verifies under the rotation-aware reader (proven by
/// `bug026_legacy_v1_drift_line_still_verifies`). The two Q4 fields keep
/// `#[serde(default)]` with NO `skip_serializing_if`, exactly matching
/// the legacy struct (they are always serialised).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimDriftPayload {
    pub ts: String,
    pub path: String,
    pub op: FimOp,
    pub baseline_sha256: Option<String>,
    pub new_sha256: Option<String>,
    pub modifier_pid: u32,
    pub modifier_uid: u32,
    pub modifier_comm: String,
    pub severity: DriftSeverity,
    #[serde(default)]
    pub decision_engine_skipped: bool,
    #[serde(default)]
    pub skip_reason: String,
    pub agent_id: String,
    /// Wave 2 (TST-004): mode, owner and group before and after, on an
    /// [`FimOp::AttrChanged`] row, and (lab PR 229) on a
    /// [`FimOp::Modified`] row whose mode or owner changed with its
    /// content. Absent on every other row, so a line written before it
    /// existed serialises (and verifies) as it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<FileAttrChange>,
}

/// External audit EVD-008 (lab PR 204): the FIM drift log's name in its v3
/// pre-images.
impl crate::chainlog::ChainPayload for FimDriftPayload {
    const KIND: &'static str = "fim_drift";
}

/// Caller-supplied fields for [`FimDriftDb::append`].
#[derive(Debug, Clone)]
pub struct FimDriftDraft {
    pub path: String,
    pub op: FimOp,
    pub baseline_sha256: Option<String>,
    pub new_sha256: Option<String>,
    pub modifier_pid: u32,
    pub modifier_uid: u32,
    pub modifier_comm: String,
    pub severity: DriftSeverity,
    pub decision_engine_skipped: bool,
    pub skip_reason: String,
    /// Wave 2 (TST-004): see [`FimDriftPayload::attrs`].
    pub attrs: Option<FileAttrChange>,
}

// ── drift DB (mirror BaselineDb) ───────────────────────────────────

/// Append-only writer for the drift log. BUG-026: now a thin wrapper
/// over the shared [`nn_evidence::chainlog::RotatingChainLog`] — it builds the
/// [`FimDriftPayload`] and the core handles chaining, signing, rotation
/// (size cap + retention), and the chattr dance via the shared
/// `StateDirProtection`. New lines are v3 (`fmt_ver`, lab PR 204); existing
/// v1 and v2 lines stay valid (see
/// `bug026_legacy_v1_drift_line_still_verifies`).
pub struct FimDriftDb {
    inner: crate::chainlog::RotatingChainLog<FimDriftPayload>,
    agent_id: [u8; 16],
}

/// Where a drift row goes: the drift log itself, or the drain's shared one
/// behind its lock. External audit FIMP-003: the drain held that lock
/// while it hashed the file, so a large file stalled every other writer of
/// the chain; the lock is now taken for the append alone.
pub trait DriftSink {
    fn append_drift(&mut self, draft: FimDriftDraft) -> Result<String>;
}

impl DriftSink for FimDriftDb {
    fn append_drift(&mut self, draft: FimDriftDraft) -> Result<String> {
        self.append(draft)
    }
}

impl DriftSink for &parking_lot::Mutex<FimDriftDb> {
    fn append_drift(&mut self, draft: FimDriftDraft) -> Result<String> {
        self.lock().append(draft)
    }
}

impl FimDriftDb {
    pub fn open(
        path: &Path,
        key: AgentSigningKey,
        agent_id: [u8; 16],
        protection: std::sync::Arc<dyn crate::chainlog::ProtectionManager>,
        cfg: crate::chainlog::RotationConfig,
    ) -> Result<Self> {
        let inner =
            crate::chainlog::RotatingChainLog::<FimDriftPayload>::open(path, key, cfg, protection)?;
        Ok(Self { inner, agent_id })
    }

    /// Append one drift row as a signed chainlog data line (rotating the
    /// log at the size cap). Returns the new line's `entry_hash` hex.
    pub fn append(&mut self, draft: FimDriftDraft) -> Result<String> {
        let payload = FimDriftPayload {
            ts: nn_evidence::time::now_micros(),
            path: draft.path,
            op: draft.op,
            baseline_sha256: draft.baseline_sha256,
            new_sha256: draft.new_sha256,
            modifier_pid: draft.modifier_pid,
            modifier_uid: draft.modifier_uid,
            modifier_comm: draft.modifier_comm,
            severity: draft.severity,
            decision_engine_skipped: draft.decision_engine_skipped,
            skip_reason: draft.skip_reason,
            agent_id: hex::encode(self.agent_id),
            attrs: draft.attrs,
        };
        self.inner.append(payload)
    }

    pub fn last_hash(&self) -> &str {
        self.inner.last_hash()
    }
}

/// Build a signed legacy-v1 `FimDriftEntry`. Production now uses the
/// chainlog core; retained ONLY so the BUG-026 byte-compat gate
/// (`bug026_legacy_v1_drift_line_still_verifies`) can produce a real
/// legacy line to verify against the rotation-aware reader.
#[cfg(test)]
fn build_signed_drift_entry(
    draft: &FimDriftDraft,
    key: &AgentSigningKey,
    agent_id: &[u8; 16],
    prev_hash: &str,
) -> Result<FimDriftEntry> {
    let ts = nn_evidence::time::now_micros();
    let mut entry = FimDriftEntry {
        ts,
        path: draft.path.clone(),
        op: draft.op,
        baseline_sha256: draft.baseline_sha256.clone(),
        new_sha256: draft.new_sha256.clone(),
        modifier_pid: draft.modifier_pid,
        modifier_uid: draft.modifier_uid,
        modifier_comm: draft.modifier_comm.clone(),
        severity: draft.severity,
        decision_engine_skipped: draft.decision_engine_skipped,
        skip_reason: draft.skip_reason.clone(),
        agent_id: hex::encode(agent_id),
        prev_hash: prev_hash.to_string(),
        entry_hash: String::new(),
        agent_sig: String::new(),
    };
    let entry_hash = compute_entry_hash(&entry)?;
    entry.entry_hash = hex::encode(entry_hash);
    let sig = key.sign(&entry_hash);
    entry.agent_sig = B64.encode(sig.to_bytes());
    Ok(entry)
}

#[cfg(test)]
fn compute_entry_hash(entry: &FimDriftEntry) -> Result<[u8; 32]> {
    debug_assert!(entry.entry_hash.is_empty());
    debug_assert!(entry.agent_sig.is_empty());
    let prev_bytes =
        hex::decode(&entry.prev_hash).map_err(|e| anyhow!("prev_hash is not valid hex: {e}"))?;
    let body =
        serde_json::to_vec(entry).map_err(|e| anyhow!("serialising drift pre-image: {e}"))?;
    let mut hasher = Sha256::new();
    hasher.update(&prev_bytes);
    hasher.update(&body);
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(digest)
}

/// BUG-022 — rebuild a watched directory's child path from the bare
/// dir path + the kernel-carried leaf in [`FimDriftRaw::child_name`]
/// (NUL-terminated), named by [`leaf_display`]. Returns `None` when the
/// leaf is empty, `.` or `..`, or contains a `/` — the kernel hands a
/// single dentry component, so a slash means a crafted / garbled record
/// (external audit NN-AUD-291: the VFS never hands `.` or `..` either;
/// refused all the same).
fn reconstruct_child_path(dir: &str, raw: &FimDriftRaw) -> Option<String> {
    let end = raw
        .child_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw.child_name.len());
    let leaf = &raw.child_name[..end];
    if leaf.is_empty() || leaf == b"." || leaf == b".." || leaf.contains(&b'/') {
        return None;
    }
    Some(format!(
        "{}/{}",
        dir.trim_end_matches('/'),
        leaf_display(leaf)
    ))
}

/// External audit NN-AUD-291 (FIMP-012): a file name as the drain names it.
/// A UTF-8 name is itself. Any other is spelled with `\xNN` for each byte
/// that is not UTF-8 and `\\` for each backslash, so that two names stay
/// two and [`fs_path`] finds the file again. It was decoded lossily
/// (U+FFFD for each such byte): a name no file has, so the new file was
/// never watched — its later in-place edits went unseen — and its drift
/// row named a file that does not exist.
fn leaf_display(leaf: &[u8]) -> String {
    use std::fmt::Write as _;
    if let Ok(name) = std::str::from_utf8(leaf) {
        return name.to_string();
    }
    let mut out = String::with_capacity(leaf.len() * 2);
    for chunk in leaf.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                out.push_str("\\\\");
            } else {
                out.push(c);
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// External audit NN-AUD-291: the bytes of a name [`leaf_display`]
/// escaped; `None` for any other text. Only its exact spelling counts: a
/// name that decodes to UTF-8 is not one it escaped (a UTF-8 name is
/// itself, backslashes included — `mnt-data\x2dvol.mount`).
fn leaf_bytes(name: &str) -> Option<Vec<u8>> {
    if !name.contains('\\') {
        return None;
    }
    let text = name.as_bytes();
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i] != b'\\' {
            out.push(text[i]);
            i += 1;
            continue;
        }
        match text.get(i + 1) {
            Some(b'\\') => {
                out.push(b'\\');
                i += 2;
            }
            Some(b'x') => {
                let hex = name.get(i + 2..i + 4)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 4;
            }
            _ => return None,
        }
    }
    (std::str::from_utf8(&out).is_err() && leaf_display(&out) == name).then_some(out)
}

/// External audit NN-AUD-291: the file a path the drain names stands for.
/// Each component [`leaf_display`] escaped is turned back into its bytes —
/// unless a file is there under the name as written: a UTF-8 name may hold
/// the same characters, and that file is the one.
fn fs_path(path: &str) -> std::borrow::Cow<'_, Path> {
    use std::os::unix::ffi::OsStringExt;
    if !path.contains('\\') || antitamper_bpf::kernel_roots::symlink_metadata(path).is_ok() {
        return std::borrow::Cow::Borrowed(Path::new(path));
    }
    let mut decoded = false;
    let mut out = Vec::with_capacity(path.len());
    for (i, component) in path.split('/').enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        match leaf_bytes(component) {
            Some(bytes) => {
                decoded = true;
                out.extend_from_slice(&bytes);
            }
            None => out.extend_from_slice(component.as_bytes()),
        }
    }
    if decoded {
        std::borrow::Cow::Owned(std::ffi::OsString::from_vec(out).into())
    } else {
        std::borrow::Cow::Borrowed(Path::new(path))
    }
}

/// The drain's pending work, between events. External audit NN-AUD-119
/// (FIMP-007): every retry queue is keyed — one entry per path or inode —
/// and capped where it grows.
struct DrainQueues {
    /// Review 58: children whose create or rename event was handled
    /// before the file existed at its final path. The LSM hooks fire
    /// before the operation, and a fast drain used to `stat` too early and
    /// skip the enrollment for good, so the dropped file's later in-place
    /// edits went unseen. Retried for [`ENROLL_RETRY_FOR`]. NN-AUD-119: a
    /// burst of short-lived files grew this queue without bound, a path
    /// once per creation.
    enroll: RetryQueue<String, Instant>,
    /// External audit FIMP-005: watched inodes renamed away from their
    /// path, waiting for the rename to land (the LSM hook fires before
    /// it). See [`settle_rename`].
    rename: RetryQueue<InodeKey, PendingRename>,
    /// External audit NN-AUD-122 (FIMP-010): symlinked watched paths whose
    /// chain an event may have changed — a link or the target behind them
    /// unlinked, renamed or replaced — waiting for the change to land, with
    /// the event (its writer is the change's).
    chain: RetryQueue<String, (Instant, FimDriftRaw)>,
    /// Lab PR 229: watched files whose setattr (chmod, chown, truncate)
    /// the drain read before it landed, waiting for it. See
    /// [`await_setattr`].
    setattr: RetryQueue<InodeKey, PendingSetattr>,
    /// See [`queue_replacement`].
    replacements: Vec<(String, FimDriftRaw)>,
    /// See [`settle_rename`] and [`returned_paths`].
    awaiting_return: Vec<(String, WatchClass)>,
    /// See [`await_chain_repair`].
    chain_awaiting: Vec<String>,
    /// Lot 369: see [`await_appearance`].
    appearing: Vec<String>,
    /// Lot 370 (F10-3): files of the list found at the last look without a
    /// record of their creation — reported at the next look if still none
    /// came (the record may wait in the ring behind the look).
    appear_seen: Vec<(String, InodeKey)>,
    /// Lot 370: paths of the list whose creation a record reported (judged
    /// with its writer) before the file was there to watch: watched at the
    /// next look, without a second event.
    appear_reported: Vec<String>,
    /// Lot 370: the directories watched for the creation of the paths
    /// awaited ([`WatchClass::AwaitParent`]).
    appear_parents: Vec<(InodeKey, String)>,
    /// Lot 373: the agent's own creations of files of the list awaited —
    /// the path, the inode it made and the SHA-256 (hex) of what it wrote
    /// ([`note_own_creation`]).
    own_created: Vec<(String, InodeKey, String)>,
}

impl std::fmt::Debug for DrainQueues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DrainQueues")
            .field("replacements", &self.replacements.len())
            .field("awaiting_return", &self.awaiting_return.len())
            .field("chain_awaiting", &self.chain_awaiting.len())
            .field("appearing", &self.appearing.len())
            .field("appear_parents", &self.appear_parents.len())
            .finish_non_exhaustive()
    }
}

impl DrainQueues {
    fn new() -> Self {
        Self {
            enroll: RetryQueue::new("child enrollment", PENDING_MAX),
            rename: RetryQueue::new("rename", PENDING_MAX),
            chain: RetryQueue::new("symlink chain", PENDING_MAX),
            setattr: RetryQueue::new("setattr", PENDING_MAX),
            replacements: Vec::new(),
            awaiting_return: Vec::new(),
            chain_awaiting: Vec::new(),
            appearing: Vec::new(),
            appear_seen: Vec::new(),
            appear_reported: Vec::new(),
            appear_parents: Vec::new(),
            own_created: Vec::new(),
        }
    }
}

/// Work on `path_map`'s queues (one set per map: a retry pass settles its
/// entries against the map they came from — the tests, which drive the
/// drain functions in parallel each with its own map, needed a thread's
/// set of their own while the queues were process-wide; R11c, lab PR 264).
/// External audit NN-AUD-119: never across a `stat` — entries are taken
/// out, worked on, and put back.
fn queues<R>(path_map: &InodePathMap, f: impl FnOnce(&mut DrainQueues) -> R) -> R {
    f(&mut path_map.queues.lock())
}

const ENROLL_RETRY_FOR: Duration = Duration::from_secs(2);

/// External audit NN-AUD-119 (FIMP-007): the cap of each retry queue.
const PENDING_MAX: usize = 1024;

/// External audit NN-AUD-119 (FIMP-007): the retry pass runs at most this
/// often. It ran at the top of every loop turn — since review 75 after
/// every event that emits — so a burst of creations cost one `stat` per
/// queued entry per event, on the only reader of the FIM ring.
const RETRY_EVERY: Duration = Duration::from_millis(5);

/// A watched inode renamed away: its path, why it was watched, since when,
/// and — external audit FIMR-004 — the renamer's event when the rename put
/// another file over it; lot 376: the rename's own event (the file found at
/// the path once it lands is checked as the renamer's: [`replacement_check`]).
#[derive(Debug, Clone)]
struct PendingRename {
    path: String,
    class: WatchClass,
    since: Instant,
    replaced: Option<FimDriftRaw>,
    renamer: FimDriftRaw,
}

/// Lab PR 229: a setattr event whose re-read found the file as baselined —
/// its path, the event (its writer is the change's), what a `stat` showed
/// before that re-read, and when to look again.
#[derive(Debug, Clone)]
struct PendingSetattr {
    path: String,
    raw: FimDriftRaw,
    seen: ChangeMark,
    since: Instant,
    next: Instant,
    gap: Duration,
}

/// Lab PR 229: the longest wait between two looks at a pending setattr.
/// The looks start [`RETRY_EVERY`] apart and double: a change that lands
/// at once (all of them, short of a preempted writer) is caught on the
/// first, and a file waited on for [`ENROLL_RETRY_FOR`] costs about ten
/// `stat`s.
const SETATTR_GAP_MAX: Duration = Duration::from_millis(250);

/// Lab PR 229: the `inode_setattr` hook fires before the change it reports
/// (`notify_change` runs the LSM hooks, then the filesystem's `setattr`),
/// and a drain that re-reads the file first finds it as it was: a `chmod
/// u+s` of a watched binary was dropped as a no-op touch, and nothing else
/// would report it. The event waits, as a rename or an enrollment does,
/// until a `stat` shows the file changed since that re-read — then it is
/// checked again as a modification by its writer ([`queue_replacement`])
/// — or for [`ENROLL_RETRY_FOR`]: a setattr that changed nothing (a touch,
/// a chmod to the same mode) or was refused. An entry already waiting for
/// the inode keeps its event and its `stat`: a change since either is seen.
fn await_setattr(
    path_map: &InodePathMap,
    key: InodeKey,
    path: &str,
    raw: &FimDriftRaw,
    seen: ChangeMark,
) {
    let now = Instant::now();
    let pending = PendingSetattr {
        path: path.to_string(),
        raw: *raw,
        seen,
        since: now,
        next: now + RETRY_EVERY,
        gap: RETRY_EVERY,
    };
    queues(path_map, |q| q.setattr.push(key, pending));
}

/// Lab PR 229: the waiting setattrs; `true` while some still wait.
fn retry_setattrs(path_map: &InodePathMap, examined: &mut usize) -> bool {
    let todo = queues(path_map, |q| q.setattr.take());
    let now = Instant::now();
    let mut left = Vec::new();
    for (key, mut p) in todo {
        if now < p.next {
            left.push((key, p));
            continue;
        }
        *examined += 1;
        match change_mark(&p.path) {
            // Gone: its unlink or rename reports it.
            None => {}
            Some(mark) if mark != p.seen => queue_replacement(path_map, &p.path, &p.raw),
            Some(_) if p.since.elapsed() >= ENROLL_RETRY_FOR => {}
            Some(_) => {
                p.gap = (p.gap * 2).min(SETATTR_GAP_MAX);
                p.next = now + p.gap;
                left.push((key, p));
            }
        }
    }
    queues(path_map, |q| {
        q.setattr.put_back(left);
        !q.setattr.is_empty()
    })
}

/// External audit NN-AUD-119 (FIMP-007): a retry queue keyed by what it
/// retries — one entry per key — with a hard cap applied where it grows.
/// An entry over the cap is dropped, counted, and reported (WARN, at most
/// once a minute): the pre-review-58 behaviour for that file, now visible.
struct RetryQueue<K, V> {
    name: &'static str,
    entries: HashMap<K, V>,
    cap: usize,
    dropped: u64,
    warned: Option<Instant>,
}

impl<K: Eq + std::hash::Hash, V> RetryQueue<K, V> {
    fn new(name: &'static str, cap: usize) -> Self {
        Self {
            name,
            entries: HashMap::new(),
            cap,
            dropped: 0,
            warned: None,
        }
    }

    /// Queue `value` under `key`; an entry already queued is merged with
    /// it (`merge(queued, new)`). `false` when the queue is full: the entry
    /// is dropped and counted.
    fn push_with(&mut self, key: K, value: V, merge: impl FnOnce(&mut V, V)) -> bool {
        if let Some(queued) = self.entries.get_mut(&key) {
            merge(queued, value);
            return true;
        }
        if self.entries.len() >= self.cap {
            self.overflow();
            return false;
        }
        self.entries.insert(key, value);
        true
    }

    /// Queue `value` under `key`; an entry already queued is kept as it is.
    fn push(&mut self, key: K, value: V) -> bool {
        self.push_with(key, value, |_, _| {})
    }

    /// Every entry, taken out of the queue to be worked on without its lock.
    fn take(&mut self) -> HashMap<K, V> {
        std::mem::take(&mut self.entries)
    }

    /// Put back the entries still pending after a pass. One queued since
    /// is kept as it is; the cap holds.
    fn put_back(&mut self, pending: impl IntoIterator<Item = (K, V)>) {
        for (k, v) in pending {
            if !self.entries.contains_key(&k) && self.entries.len() >= self.cap {
                self.overflow();
                continue;
            }
            self.entries.entry(k).or_insert(v);
        }
    }

    fn overflow(&mut self) {
        self.dropped += 1;
        if self
            .warned
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
        {
            self.warned = Some(Instant::now());
            warn!(
                target: "fim.drain",
                queue = self.name,
                cap = self.cap,
                dropped_total = self.dropped,
                "FIM retry queue full — entries over the cap are dropped: a file dropped into a \
                 watched directory may stay unwatched, a rename or a symlink change unchecked"
            );
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// External audit NN-AUD-119 (FIMP-007): a periodic step of the drain loop,
/// run at most once per `every` however often the loop turns.
#[derive(Debug)]
struct Pacer {
    every: Duration,
    last: Option<Instant>,
}

impl Pacer {
    fn new(every: Duration) -> Self {
        Self { every, last: None }
    }

    /// Whether the step is due at `now` (and, if so, that it ran then).
    fn due(&mut self, now: Instant) -> bool {
        if self
            .last
            .is_some_and(|t| now.saturating_duration_since(t) < self.every)
        {
            return false;
        }
        self.last = Some(now);
        true
    }
}

/// External audit FIMR-004: watched paths whose file another one replaced
/// by a rename over it (`mv` of a prepared file onto a binary, a PAM
/// module, a unit: how installers and rootkits alike swap a file), with
/// the renamer's event, once the rename landed. The rename alone reached
/// only the rename rules; every rule guarding the path's content watches
/// modifications. Each is checked as one: the new file against the
/// baseline, attributed to the renamer.
const REPLACEMENTS_MAX: usize = 1024;

fn queue_replacement(path_map: &InodePathMap, path: &str, renamed: &FimDriftRaw) {
    queues(path_map, |q| {
        if q.replacements.len() < REPLACEMENTS_MAX {
            q.replacements.push((path.to_string(), *renamed));
        } else {
            warn!(target: "fim.drain", path, "replacement checks queue full — this replacement is not checked");
        }
    });
}

/// The queued replacements as modification events of the file now at each
/// path, by the renamer. A path holding nothing any more is dropped.
fn replacement_raws(path_map: &InodePathMap) -> Vec<FimDriftRaw> {
    let queued = queues(path_map, |q| std::mem::take(&mut q.replacements));
    queued
        .into_iter()
        .filter_map(|(path, raw)| replacement_raw(&path, raw))
        .collect()
}

/// A replacement as a modification event of the file now at `path`.
fn replacement_raw(path: &str, mut raw: FimDriftRaw) -> Option<FimDriftRaw> {
    let key = key_for_path(&fs_path(path)).ok()?;
    // the rename has landed: read what is there now
    raw.timestamp_ns = monotonic_ns();
    raw.target_dev = key.dev;
    raw.target_ino = key.ino;
    raw.op = FimOp::Modified as u8;
    // the review of #583 (F1): only the drain's own mark of a rename away
    // ([`replacement_check`]) is kept — the rename record's bits describe
    // the rename, not this check
    raw.op_flags &= FIM_RENAMED_AWAY;
    raw.dest_dev = 0;
    raw.dest_ino = 0;
    raw.child_name = [0u8; FIM_CHILD_NAME_LEN];
    raw.child_name_flags = 0;
    Some(raw)
}

/// What a retry pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetryPass {
    /// Entries are still waiting.
    waiting: bool,
    /// Entries looked at (each costs a `stat` or more).
    examined: usize,
}

/// Retry the pending renames, enrollments, symlink-chain checks and
/// setattrs (lab PR 229).
/// External audit NN-AUD-119 (FIMP-007): each queue is taken out under its
/// lock and worked on without it — the `stat`s ran under the lock, entry
/// by entry — and what is still pending is put back.
fn retry_pending_enrollments(
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) -> RetryPass {
    let mut examined = 0;
    let renames = queues(path_map, |q| q.rename.take());
    examined += renames.len();
    let mut left = Vec::new();
    for (key, p) in renames {
        let settled = settle_rename(&key, &p.path, p.class, path_map, watched_paths);
        if settled != Settled::NotLanded {
            if let Some(raw) = replacement_check(settled, p.class, p.replaced, &p.renamer) {
                queue_replacement(path_map, &p.path, &raw);
            }
        } else if p.since.elapsed() < ENROLL_RETRY_FOR {
            left.push((key, p));
        }
    }
    let renames_waiting = queues(path_map, |q| {
        q.rename.put_back(left);
        !q.rename.is_empty()
    });
    let enrolls_waiting = retry_enrollments(path_map, watched_paths, &mut examined);
    let chains_waiting = retry_chain_checks(path_map, watched_paths, &mut examined);
    let setattrs_waiting = retry_setattrs(path_map, &mut examined);
    RetryPass {
        waiting: renames_waiting || enrolls_waiting || chains_waiting || setattrs_waiting,
        examined,
    }
}

/// The waiting child enrollments; `true` while some still wait.
fn retry_enrollments(
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
    examined: &mut usize,
) -> bool {
    let todo = queues(path_map, |q| q.enroll.take());
    *examined += todo.len();
    let left: Vec<(String, Instant)> = todo
        .into_iter()
        .filter(|(path, since)| {
            !enroll_path(path, WatchClass::RuntimeChild, path_map, watched_paths)
                && since.elapsed() < ENROLL_RETRY_FOR
        })
        .collect();
    queues(path_map, |q| {
        q.enroll.put_back(left);
        !q.enroll.is_empty()
    })
}

/// External audit NN-AUD-122 (FIMP-010): the symlink chains an event may
/// have changed, re-resolved. One that changed is watched anew and its path
/// checked against the baseline, attributed to the event's writer — as a
/// file renamed over a watched one is (FIMR-004). One unchanged after
/// [`ENROLL_RETRY_FOR`] was not changed (the operation was refused).
fn retry_chain_checks(
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
    examined: &mut usize,
) -> bool {
    let todo = queues(path_map, |q| q.chain.take());
    *examined += todo.len();
    let mut left = Vec::new();
    for (owner, (since, raw)) in todo {
        if chain_keys_now(&owner) != path_map.chain(&owner) {
            enroll_chain(&owner, path_map, watched_paths);
            queue_replacement(path_map, &owner, &raw);
        } else if since.elapsed() < ENROLL_RETRY_FOR {
            left.push((owner, (since, raw)));
        }
    }
    queues(path_map, |q| {
        q.chain.put_back(left);
        !q.chain.is_empty()
    })
}

/// `true` while a retry queue holds entries.
fn retries_waiting(path_map: &InodePathMap) -> bool {
    queues(path_map, |q| {
        !q.rename.is_empty() || !q.enroll.is_empty() || !q.chain.is_empty() || !q.setattr.is_empty()
    })
}

/// What [`settle_rename`] found at the watched path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settled {
    /// The path still resolves to the renamed inode: the rename has not
    /// landed yet, or was refused.
    NotLanded,
    /// Nothing is at the path (a return is awaited, but a runtime child's).
    Gone,
    /// Another file is at the path, watched in the renamed one's place.
    Replaced,
}

/// External audit FIMP-005: a watched file renamed away keeps its inode,
/// which went on resolving to the watched path — every later event on the
/// moved file was reported under the watched name (`mv authorized_keys
/// authorized_keys.bak`, then an edit of the copy, drew the
/// authorized_keys rule's kill). Once the path no longer resolves to
/// `key`, forget `key` and watch whatever now lives at the path, as
/// `class`. [`Settled::NotLanded`] while the path still resolves to `key`.
fn settle_rename(
    key: &InodeKey,
    path: &str,
    class: WatchClass,
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) -> Settled {
    if matches!(key_for_path(&fs_path(path)), Ok(k) if k == *key) {
        return Settled::NotLanded;
    }
    forget_if_gone(key, path, path_map, watched_paths);
    // A replacement may already sit at the path (rename-over). If nothing
    // does, wait for one: see [`returned_paths`]. External audit NN-AUD-119:
    // not for a runtime child — a file put back in a watched directory is
    // enrolled by the directory's own event, and children renamed away
    // (`crontab`'s temporary file) filled the list for good.
    // Lot 376: the size of the file there read BEFORE the kernel watches it,
    // as at the start (lot 340, lot 350 F2-1): every write a record of it
    // reports comes after — rsyslogd's appends to the log logrotate put
    // there are measured against it, never against the old file's baseline.
    let watched_size = antitamper_bpf::kernel_roots::symlink_metadata(fs_path(path))
        .ok()
        .filter(|m| m.is_file())
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            (m.ino(), m.len())
        });
    if enroll_path(path, class, path_map, watched_paths) {
        if let Some((ino, size)) = watched_size {
            if let Some(now) = key_for_path(&fs_path(path)).ok().filter(|k| k.ino == ino) {
                path_map.note_size(&now, size);
            }
        }
        return Settled::Replaced;
    }
    if class != WatchClass::RuntimeChild {
        await_return(path_map, path, class);
    }
    Settled::Gone
}

/// The renamer's event to check the file at the path with, as a
/// modification of the path by the renamer ([`queue_replacement`]), once a
/// rename of the watched inode landed:
/// - external audit FIMR-004: the rename put another file over it (the
///   kernel flagged the replaced inode: `replaced`);
/// - lot 376 (the rc9 soak: NN-L-FIM-005 High by rsyslogd at a host's
///   shutdown): or another file stood at the path when it landed — renamed
///   away and a new file put there (logrotate's `create`, an editor's
///   backup rename, `mv` away then a new file written). That file was
///   watched with no check and no size read, so its first record —
///   rsyslogd's next close, often its last flush at the shutdown, hours
///   later — was measured against the old file's baseline: the rotation's
///   shrink judged late, on rsyslogd. It is the renamer's change of the
///   path, judged when it lands (logrotate by hand: High; under its timer:
///   Low), and its read is the new file's measure for the appends after it.
///   Not for a runtime child: its directory's own event enrolls and judges
///   the file put back.
fn replacement_check(
    settled: Settled,
    class: WatchClass,
    replaced: Option<FimDriftRaw>,
    renamer: &FimDriftRaw,
) -> Option<FimDriftRaw> {
    replaced.or_else(|| {
        (settled == Settled::Replaced && class != WatchClass::RuntimeChild).then(|| {
            // the review of #583 (F1): renamed AWAY — the content kept under
            // the new name — not over (`replaced`), not a write in place
            let mut away = *renamer;
            away.op_flags = FIM_RENAMED_AWAY;
            away
        })
    })
}

/// Wait for a file to come back at `path`, watched as `class`.
fn await_return(path_map: &InodePathMap, path: &str, class: WatchClass) {
    queues(path_map, |q| {
        let awaiting = &mut q.awaiting_return;
        if !awaiting.iter().any(|(p, _)| p == path) && awaiting.len() < AWAITING_RETURN_MAX {
            awaiting.push((path.to_string(), class));
        }
    });
}

/// External audit FIMP-005: watched paths whose file was renamed away and
/// not replaced, with why they were watched. The kernel watches inodes, and
/// nothing tells the drain when a file comes back to a path no watched
/// inode holds — `mv` back, or a new file put there. The drain looks once a
/// second ([`AWAITING_RETURN_EVERY`]); a file back at its path is watched
/// again and checked against the baseline as a creation: a replacement is
/// a change of the watched file.
const AWAITING_RETURN_MAX: usize = 256;
const AWAITING_RETURN_EVERY: Duration = Duration::from_secs(1);

/// Paths back at their place since the last look: enrolled again, and
/// returned with their new inode for a drift check.
fn returned_paths(
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) -> Vec<InodeKey> {
    let todo = queues(path_map, |q| std::mem::take(&mut q.awaiting_return));
    let mut back = Vec::new();
    for (path, class) in todo {
        match key_for_path(&fs_path(&path)) {
            Ok(key) if enroll_path(&path, class, path_map, watched_paths) => back.push(key),
            _ => await_return(path_map, &path, class),
        }
    }
    back
}

/// External audit NN-AUD-122 (FIMP-010): symlinked watched paths whose
/// final target is missing. Nothing the kernel watches tells the drain when
/// it is back — a re-created `/etc/alternatives/nc` touches no watched
/// inode — so the drain looks with the renamed-away paths, once a second,
/// and checks the path as a creation once its chain is whole.
const CHAIN_AWAITING_MAX: usize = 256;

/// Wait for the final target behind `owner` to exist again.
pub(crate) fn await_chain_repair(path_map: &InodePathMap, owner: &str) {
    queues(path_map, |q| {
        let awaiting = &mut q.chain_awaiting;
        if !awaiting.iter().any(|p| p == owner) && awaiting.len() < CHAIN_AWAITING_MAX {
            awaiting.push(owner.to_string());
        }
    });
}

/// Symlinked paths whose chain is whole again: watched anew, and returned
/// with their own inode for a drift check. A path gone itself is dropped
/// (its own rename or deletion handling covers it).
fn repaired_chains(
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) -> Vec<InodeKey> {
    let todo = queues(path_map, |q| std::mem::take(&mut q.chain_awaiting));
    let mut back = Vec::new();
    for owner in todo {
        match crate::fim::attach::plan_path_watches(Path::new(&owner)) {
            Ok(plan) if !plan.broken => {
                enroll_chain(&owner, path_map, watched_paths);
                back.push(plan.own);
            }
            Ok(_) => await_chain_repair(path_map, &owner),
            Err(_) => {}
        }
    }
    back
}

/// Lot 369 (the soak of rc5, Debian 13: a user's crontab installed after
/// `apt install cron` drew no NN-L-FIM-007): a path of the watch list
/// absent at the agent's start (`/var/spool/cron/crontabs` on a host
/// without cron) was never watched — the kernel watches inodes, and nothing
/// told the drain the path had come into being. Such paths are looked at
/// with the renamed-away ones, once a second ([`AWAITING_RETURN_EVERY`]),
/// and watched as a path of the list once there — a directory then reports
/// every file put in it, as at the start.
///
/// Lot 370 (F10-3): a FILE of the list that appears is an event, judged as
/// a modification of it would be — `/etc/ld.so.preload` (NN-L-FIM-022) and
/// `/root/.ssh/authorized_keys` (NN-L-FIM-004) are absent on most hosts, and
/// their first creation is the act those rules exist for; it was watched
/// from then on, not reported. The nearest directory there of each awaited
/// path is watched for that path's creation alone
/// ([`WatchClass::AwaitParent`]): the kernel's record of it names the
/// writer, and a package manager's write is judged as such. A file the look
/// finds with no record of its creation (made in a directory created within
/// the second before, or linked in) is reported at the next look, its
/// writer unknown. Residual, said: a file already in a directory of the
/// list when that directory appears is watched, not reported.
const APPEARING_MAX: usize = 512;

/// Lot 369: watch `path` (of the watch list) once it exists.
pub fn await_appearance(path_map: &InodePathMap, path: &str) {
    queues(path_map, |q| {
        let awaiting = &mut q.appearing;
        if !awaiting.iter().any(|p| p == path) && awaiting.len() < APPEARING_MAX {
            awaiting.push(path.to_string());
        }
    });
}

/// Lot 370 (F10-3): `child` (a creation a record reported) is a path of
/// the list awaited — no longer awaited: the record is its event.
fn take_awaited(path_map: &InodePathMap, child: &str) -> bool {
    queues(path_map, |q| {
        let Some(at) = q.appearing.iter().position(|p| p == child) else {
            return false;
        };
        q.appearing.swap_remove(at);
        q.appear_seen.retain(|(p, _)| p != child);
        true
    })
}

/// Lot 373 (the rc7 soak's NN-L-FIM-024 at every boot): the agent itself
/// created `path` of the list — the inode `key`, with the bytes whose
/// SHA-256 is `sha256` (hex) — as its boot sweep re-creates the
/// control-surface files of the tmpfs `/run/northnarrow` after every
/// reboot. The agent is a protected pid: the kernel reports none of its
/// writes, and the look at the awaited paths judged the file a creation by
/// an unknown writer (a Critical, COMBAT locked, "would isolate the host").
/// Told to the drain BEFORE the inode is watched: at its next look the path
/// is watched with no event only while it still holds that inode with that
/// content. Another inode there, another content, or a path with no such
/// note is judged as before; a write after the watch is a kernel record
/// with its writer.
pub fn note_own_creation(path_map: &InodePathMap, path: &str, key: InodeKey, sha256: &str) {
    queues(path_map, |q| {
        q.own_created.retain(|(p, _, _)| p != path);
        if q.own_created.len() < APPEARING_MAX {
            q.own_created
                .push((path.to_string(), key, sha256.to_string()));
        }
    });
}

/// Lot 373: the agent's own creation noted for `path` ([`note_own_creation`])
/// taken out — its content's hash when it made the inode `key` (another
/// inode is not its creation).
fn take_own_creation(path_map: &InodePathMap, path: &str, key: InodeKey) -> Option<String> {
    queues(path_map, |q| {
        let at = q.own_created.iter().position(|(p, _, _)| p == path)?;
        let (_, made, sha) = q.own_created.swap_remove(at);
        (made == key).then_some(sha)
    })
}

/// Lot 373: the SHA-256 (hex) of the regular file at `path` now, read as a
/// drift's re-hash reads it.
fn content_sha256(path: &str) -> Option<String> {
    compute_baseline(&fs_path(path))
        .ok()?
        .into_iter()
        .find(|d| !d.is_symlink)
        .map(|d| d.sha256)
}

/// Lot 373: a creation no kernel record reported (`writer_unknown`) of a
/// bait: whether the file the event names (its inode) holds the bait of its
/// path as the agent and the install write it — read through a descriptor
/// that follows no link, the inode checked to be the event's, the bytes
/// hashed to the event's content. `false` when anything differs or cannot
/// be read: NN-L-FIM-024 judges it Critical.
fn holds_own_bait(fe: &FimEvent) -> bool {
    holds_own_bait_at(fe, &fe.path)
}

/// [`holds_own_bait`] of `fe`'s file, its content judged as the bait of
/// `bait` (the event's own path; another in tests, whose files are not at
/// the baits' paths).
fn holds_own_bait_at(fe: &FimEvent, bait: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(want) = fe.file_key else {
        return false;
    };
    let Ok(f) = antitamper_bpf::kernel_roots::open(
        fs_path(&fe.path),
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
    ) else {
        return false;
    };
    let Ok(m) = f.metadata() else {
        return false;
    };
    let dev = crate::anti_tamper::filesystem::stat_dev_to_kernel_dev(m.dev());
    if !m.is_file() || (dev, m.ino()) != (want.dev, want.ino) {
        return false;
    }
    let Ok(bytes) = antitamper_bpf::kernel_roots::read_file_bounded(&f, BAIT_READ_MAX) else {
        return false;
    };
    let hashed: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&bytes).into();
    fe.new_sha256 == Some(hashed) && nn_core::fim::baits::is_bait_rendering(bait, &bytes)
}

/// Lot 373: the most of a bait [`holds_own_bait`] reads (a bait is under
/// 1 KiB; a larger file is not one).
const BAIT_READ_MAX: u64 = 64 * 1024;

/// Lot 370: a path of the list whose creation a record reported, not there
/// yet to watch (the hook runs before the file is made).
fn note_reported(path_map: &InodePathMap, path: &str) {
    queues(path_map, |q| {
        if !q.appear_reported.iter().any(|p| p == path) && q.appear_reported.len() < APPEARING_MAX {
            q.appear_reported.push(path.to_string());
        }
    });
}

/// The most components the look climbs from an awaited path to the
/// directory there.
const APPEAR_PARENT_DEPTH: usize = 16;

/// Lot 370: the nearest directory there above `path` (absent), by its own
/// name — a symlinked one is not a directory here.
fn nearest_parent(path: &str) -> Option<(InodeKey, String)> {
    let mut dir = Path::new(path).parent();
    for _ in 0..APPEAR_PARENT_DEPTH {
        let d = dir?;
        let named = fs_path(&d.to_string_lossy()).into_owned();
        if let Ok(m) = antitamper_bpf::kernel_roots::symlink_metadata(&named) {
            if !m.is_dir() {
                return None;
            }
            let key = key_for_path(&named).ok()?;
            return Some((key, d.to_string_lossy().into_owned()));
        }
        dir = d.parent();
    }
    None
}

/// What a look at the awaited paths found ([`appeared_paths`]).
#[derive(Debug, Default)]
struct Appeared {
    /// Paths there now, watched.
    watched: usize,
    /// Lot 370: files of the list that appeared with no record of their
    /// creation — each checked as a creation, its writer unknown.
    created: Vec<InodeKey>,
}

/// Lot 369: the paths of the watch list there since the last look, watched
/// now (as a path of the list: its links and target too). Lot 370 (F10-3):
/// a file reported by no record since the look before is a creation; the
/// directories watched for the creations follow the paths still awaited.
fn appeared_paths(
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) -> Appeared {
    let (todo, seen, reported) = queues(path_map, |q| {
        (
            std::mem::take(&mut q.appearing),
            std::mem::take(&mut q.appear_seen),
            std::mem::take(&mut q.appear_reported),
        )
    });
    let mut out = Appeared::default();
    // a creation a record reported: watched, no second event
    for path in reported {
        if key_for_path(&fs_path(&path)).is_ok()
            && enroll_path(&path, WatchClass::Configured, path_map, watched_paths)
        {
            out.watched += 1;
        } else {
            note_reported(path_map, &path);
        }
    }
    let mut parents: Vec<(InodeKey, String)> = Vec::new();
    for path in todo {
        let file = fs_path(&path).into_owned();
        let key = match key_for_path(&file) {
            Ok(key) => key,
            Err(_) => {
                await_appearance(path_map, &path);
                if let Some(p) = nearest_parent(&path) {
                    if !parents.iter().any(|(k, _)| *k == p.0) {
                        parents.push(p);
                    }
                }
                continue;
            }
        };
        let is_dir =
            antitamper_bpf::kernel_roots::symlink_metadata(&file).is_ok_and(|m| m.is_dir());
        // lot 373: the agent's own creation (its boot sweep's re-created
        // `/run` pair), still that inode with what it wrote: watched, no
        // event
        if !is_dir {
            if let Some(sha) = take_own_creation(path_map, &path, key) {
                if content_sha256(&path).as_deref() == Some(sha.as_str()) {
                    if enroll_path(&path, WatchClass::Configured, path_map, watched_paths) {
                        out.watched += 1;
                        info!(target: "fim.drain", path = %nn_model::log_escape::Escaped(&path), "a file of the watch list the agent itself created is there with what it wrote: watched, not a creation by an unknown writer");
                    } else {
                        note_own_creation(path_map, &path, key, &sha);
                        await_appearance(path_map, &path);
                    }
                    continue;
                }
                warn!(target: "fim.drain", path = %nn_model::log_escape::Escaped(&path), "a file of the watch list the agent created holds something else now: checked as a creation, its writer unknown");
            }
        }
        // a file: one look for its creation's record, which may wait in
        // the ring behind this look
        if !is_dir && !seen.iter().any(|(p, k)| *p == path && *k == key) {
            queues(path_map, |q| {
                if q.appear_seen.len() < APPEARING_MAX {
                    q.appear_seen.push((path.clone(), key));
                }
            });
            await_appearance(path_map, &path);
            if let Some(p) = nearest_parent(&path) {
                if !parents.iter().any(|(k, _)| *k == p.0) {
                    parents.push(p);
                }
            }
            continue;
        }
        if enroll_path(&path, WatchClass::Configured, path_map, watched_paths) {
            out.watched += 1;
            if is_dir {
                info!(target: "fim.drain", path = %nn_model::log_escape::Escaped(&path), "a path of the watch list absent at the start is there now: watched");
            } else {
                warn!(target: "fim.drain", path = %nn_model::log_escape::Escaped(&path), "a file of the watch list absent at the start was created with no record of it: checked as a creation, its writer unknown");
                out.created.push(key);
            }
        } else {
            await_appearance(path_map, &path);
        }
    }
    watch_parents(path_map, watched_paths, parents);
    out
}

/// Lot 370: watch `wanted` as the directories of the awaited paths, and
/// stop watching those no longer wanted (as long as nothing else took
/// their inode). A directory the kernel map cannot take is not one.
fn watch_parents(
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
    wanted: Vec<(InodeKey, String)>,
) {
    let current = queues(path_map, |q| std::mem::take(&mut q.appear_parents));
    for (key, path) in &current {
        if !wanted.iter().any(|(k, _)| k == key)
            && path_map.class_of(key) == Some(WatchClass::AwaitParent)
        {
            path_map.remove(key);
            if let Some(w) = watched_paths {
                w.lock().unenroll(*key);
            }
            debug!(target: "fim.drain", path = %nn_model::log_escape::Escaped(path), "no path of the list awaited under it: no longer watched");
        }
    }
    let mut kept = Vec::new();
    for (key, path) in wanted {
        let held = path_map.class_of(&key);
        if held.is_some_and(|c| c != WatchClass::AwaitParent) {
            // already watched as more: its records are read as that
            kept.push((key, path));
            continue;
        }
        if held.is_none()
            && !watch_inode(key, &path, WatchClass::AwaitParent, path_map, watched_paths)
        {
            path_map.remove(&key);
            continue;
        }
        kept.push((key, path));
    }
    queues(path_map, |q| q.appear_parents = kept);
}

/// `true` while a renamed-away path waits for its file, or a symlinked one
/// for its target, or (lot 369) a path of the list absent at the start.
fn awaiting_returns(path_map: &InodePathMap) -> bool {
    queues(path_map, |q| {
        !q.awaiting_return.is_empty() || !q.chain_awaiting.is_empty() || !q.appearing.is_empty()
    })
}

/// External audit FIMP-005: the drift record for a file back at a watched
/// path — a creation, whose writer the drain cannot know.
fn returned_raw(key: InodeKey) -> FimDriftRaw {
    let mut raw: FimDriftRaw = bytemuck::Zeroable::zeroed();
    raw.timestamp_ns = monotonic_ns();
    raw.target_dev = key.dev;
    raw.target_ino = key.ino;
    raw.op = FimOp::Created as u8;
    raw
}

/// External audit FIMP-004: watch `path` by the inode it holds now — the
/// recompute task's re-baseline (an operator's `nn-admin fim baseline`, a
/// path added to the overlay) wrote the chain but left the kernel watching
/// the inode of boot time, or nothing. Inodes the path held before are
/// forgotten (map and `WATCHED_PATHS`), so an old file elsewhere does not
/// answer for it. External audit NN-AUD-122: behind a symlink, the links
/// and the target are watched as they are now. `false` when nothing is at
/// the path.
pub fn reenroll_path(
    path: &str,
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) -> bool {
    let Ok(key) = key_for_path(Path::new(path)) else {
        return false;
    };
    for stale in path_map.keys_for_path(path) {
        if stale != key {
            path_map.remove(&stale);
            if let Some(w) = watched_paths {
                w.lock().unenroll(stale);
            }
        }
    }
    enroll_path(path, WatchClass::Configured, path_map, watched_paths)
}

/// Watch whatever is at `path` now, as `class` — BUG-022: a file dropped
/// into a watched directory, so a later in-place edit is observed directly
/// by the BUG-023 write-then-close hook. For a configured path, the links
/// and the target behind it too (NN-AUD-122). `false` when nothing is at
/// the path (yet: a child is queued for a retry, review 58).
fn enroll_path(
    path: &str,
    class: WatchClass,
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) -> bool {
    // External audit NN-AUD-291: by the file's own name.
    let file = fs_path(path);
    let Ok(key) = key_for_path(&file) else {
        return false;
    };
    watch_inode(key, path, class, path_map, watched_paths);
    // External audit EBPF-016: a new watch on overlayfs, FUSE or NFS.
    crate::fs_type::note_identity(&file);
    if class == WatchClass::Configured {
        enroll_chain(path, path_map, watched_paths);
    }
    true
}

/// External audit NN-AUD-122 (FIMP-010): watch the links and the target
/// behind `owner` as they are now, named by `owner`. Those no longer behind
/// it stop being watched, unless another watched link passes through them.
/// A chain whose final target is missing waits for it
/// ([`await_chain_repair`]).
fn enroll_chain(
    owner: &str,
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) {
    let plan = crate::fim::attach::plan_path_watches(Path::new(owner)).ok();
    let hops: Vec<InodeKey> = plan
        .as_ref()
        .map(|p| p.hops.iter().map(|(_, k)| *k).collect())
        .unwrap_or_default();
    let broken = plan.as_ref().is_some_and(|p| p.broken);
    let before = path_map.chain(owner);
    if hops.is_empty() && before.is_empty() && !broken {
        // not a symlink, and never was one here
        return;
    }
    path_map.set_chain(owner, hops.clone());
    for old in before {
        if !hops.contains(&old) && path_map.release_hop(owner, old) {
            if let Some(w) = watched_paths {
                w.lock().unenroll(old);
            }
        }
    }
    for key in hops {
        watch_inode(key, owner, WatchClass::ChainHop, path_map, watched_paths);
    }
    if broken {
        await_chain_repair(path_map, owner);
    }
}

/// The hop inodes behind `owner` now: empty when it is not a symlink, or
/// its chain cannot be followed.
fn chain_keys_now(owner: &str) -> Vec<InodeKey> {
    crate::fim::attach::plan_path_watches(Path::new(owner))
        .map(|p| p.hops.into_iter().map(|(_, k)| k).collect())
        .unwrap_or_default()
}

/// External audit NN-AUD-120 (FIMP-008): how many runtime children
/// [`watch_inode`] evicts, at most, to make room in a full kernel map.
const MAKE_ROOM_TRIES: usize = 8;

/// External audit NN-AUD-120 (FIMP-008): watch inode `key` as `path` of
/// `class`, in the drain's map and in the kernel's `WATCHED_PATHS`. A
/// runtime child over [`RUNTIME_CHILD_CAP`] evicts the oldest one; a full
/// kernel map evicts the oldest runtime children to make room — never an
/// entry of another class, whatever is enrolled. An eviction or a refusal
/// is an ERROR and a signed `subsystem_degraded` (`fim_watch_map_full`,
/// rate-limited: [`WatchPressure`]); a full map used to refuse everything,
/// a canary decoy included, with a WARN. `true` when the kernel watches
/// `key` (always without a kernel map: nothing there refuses).
pub fn watch_inode(
    key: InodeKey,
    path: &str,
    class: WatchClass,
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) -> bool {
    let mut evicted = 0u64;
    if let Some((old, _)) = path_map.insert_as(key, path.to_string(), class) {
        if let Some(wp) = watched_paths {
            wp.lock().unenroll(old);
        }
        evicted += 1;
    }
    let mut watched = true;
    if let Some(wp) = watched_paths {
        let mut wp = wp.lock();
        watched = wp.enroll(key);
        for _ in 0..MAKE_ROOM_TRIES {
            if watched {
                break;
            }
            let Some((old, _)) = path_map.evict_oldest_child(Some(key)) else {
                break;
            };
            wp.unenroll(old);
            evicted += 1;
            watched = wp.enroll(key);
        }
    }
    if !watched && class == WatchClass::RuntimeChild {
        // not watched: not counted as watched either
        path_map.remove(&key);
    }
    if evicted > 0 || !watched {
        note_watch_pressure(evicted, u64::from(!watched), path, path_map);
    }
    watched
}

/// External audit NN-AUD-120 (FIMP-008): runtime children evicted and
/// watches refused since boot. Reported as an ERROR at most once per
/// [`PRESSURE_LOG_EVERY`], and as a signed `subsystem_degraded`
/// (`fim_watch_map_full`) at most once per [`PRESSURE_ATTEST_EVERY`], each
/// with the totals.
#[derive(Debug)]
struct WatchPressure {
    evicted: u64,
    refused: u64,
    logged: Option<Instant>,
    attested: Option<Instant>,
}

const PRESSURE_LOG_EVERY: Duration = Duration::from_secs(60);
const PRESSURE_ATTEST_EVERY: Duration = Duration::from_secs(3600);

impl WatchPressure {
    const fn new() -> Self {
        Self {
            evicted: 0,
            refused: 0,
            logged: None,
            attested: None,
        }
    }

    /// Count `evicted` and `refused` at `now`: whether the ERROR and the
    /// signed record are due.
    fn note(&mut self, evicted: u64, refused: u64, now: Instant) -> (bool, bool) {
        self.evicted += evicted;
        self.refused += refused;
        let due = |last: Option<Instant>, every: Duration| {
            last.is_none_or(|t| now.saturating_duration_since(t) >= every)
        };
        let log = due(self.logged, PRESSURE_LOG_EVERY);
        if log {
            self.logged = Some(now);
        }
        let attest = due(self.attested, PRESSURE_ATTEST_EVERY);
        if attest {
            self.attested = Some(now);
        }
        (log, attest)
    }
}

static WATCH_PRESSURE: parking_lot::Mutex<WatchPressure> =
    parking_lot::Mutex::new(WatchPressure::new());

fn note_watch_pressure(evicted: u64, refused: u64, path: &str, path_map: &InodePathMap) {
    let (log, attest, evicted_total, refused_total) = {
        let mut p = WATCH_PRESSURE.lock();
        let (log, attest) = p.note(evicted, refused, Instant::now());
        (log, attest, p.evicted, p.refused)
    };
    let children = path_map.child_count();
    let cap = path_map.child_cap();
    if log {
        tracing::error!(
            target: "fim.drain",
            path,
            evicted_total,
            refused_total,
            runtime_children = children,
            runtime_child_cap = cap,
            capacity = crate::fim::attach::WATCHED_PATHS_CAPACITY,
            "FIM WATCH SET FULL: runtime children evicted or watches refused — the oldest files \
             dropped into watched directories are no longer watched for in-place edits; a \
             refused path is not watched at all"
        );
    }
    if attest {
        if let Some(log) = path_map.audit.get() {
            let draft = watch_map_full_draft(evicted_total, refused_total, children, cap);
            if let Err(e) = log.lock().append(draft) {
                warn!(
                    error = format!("{e:#}"),
                    "attesting the full FIM watch set failed"
                );
            }
        }
    }
}

/// The signed `subsystem_degraded` record of a full FIM watch set.
fn watch_map_full_draft(
    evicted: u64,
    refused: u64,
    children: usize,
    cap: usize,
) -> crate::audit::AuditEntryDraft {
    let detail = format!(
        "fim_watch_map_full: {evicted} runtime child watch(es) evicted and {refused} watch(es) \
         refused since boot ({children}/{cap} runtime children watched) — not every file \
         dropped into a watched directory is watched"
    );
    crate::audit::AuditEntryDraft {
        op: crate::self_integrity::AUDIT_OP.to_string(),
        extra: serde_json::json!({
            "kind": "subsystem_degraded",
            "detail": detail,
            "at_boot": false,
            "reason": "fim_watch_map_full",
            "evicted": evicted,
            "refused": refused,
            "runtime_children": children,
            "runtime_child_cap": cap,
        }),
        key_fp: "agent-self".to_string(),
        cosigner_fps: Vec::new(),
        result: "detected".to_string(),
        client_pid: std::process::id(),
        client_uid: 0,
        client_comm: "northnarrow-agent".to_string(),
        client_exe: None,
    }
}

/// External audit NN-AUD-120 (FIMP-008): runtime children whose file is
/// gone stop being watched — a Deleted event the ring dropped, a directory
/// removed with its files: removal was only ever on a processed event.
/// Every [`CHILD_GC_EVERY`]; returns how many went.
const CHILD_GC_EVERY: Duration = Duration::from_secs(60);

fn gc_runtime_children(
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) -> usize {
    let mut gone = 0;
    for (key, path) in path_map.runtime_children() {
        if !matches!(key_for_path(&fs_path(&path)), Ok(k) if k == key) {
            path_map.remove(&key);
            if let Some(wp) = watched_paths {
                wp.lock().unenroll(key);
            }
            gone += 1;
        }
    }
    gone
}

/// Review 57: once a watched file is deleted its inode number is free, and
/// the filesystem reuses it for unrelated files (ext4 does so at once). If
/// the path no longer resolves to `key` (gone, or replaced by another
/// inode), stop watching `key`; if it still does (the unlink was refused,
/// or another hard link remains), keep it.
fn forget_if_gone(
    key: &InodeKey,
    path: &str,
    path_map: &InodePathMap,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
) {
    let now = key_for_path(&fs_path(path));
    if matches!(now, Ok(k) if k == *key) {
        return;
    }
    // External audit NN-AUD-120: the inode is named by another path since
    // — a file renamed within watched directories (`tmp.X` to its final
    // name), enrolled under the new name by the directory's event before
    // the rename of the old name was settled. It is live there.
    if path_map.lookup(key).is_some_and(|p| p != path) {
        return;
    }
    path_map.remove(key);
    if let Some(wp) = watched_paths {
        wp.lock().unenroll(*key);
    }
    // External audit NN-AUD-122: a symlinked path gone takes the links and
    // the target behind it out of the watch (they were named by it); they
    // are watched again with it, when it is back.
    if now.is_err() && !path_map.chain(path).is_empty() {
        enroll_chain(path, path_map, watched_paths);
    }
}

// ── process_drift (pure, testable) ─────────────────────────────────

/// Reusable single-event processor. The async drain loop calls
/// this per `FimDriftRaw`; tests call it directly with seeded
/// state to exercise every branch.
///
/// Steps:
/// 1. Resolve `(dev, ino)` → path. Missing → warn-and-skip (a
///    drift event whose path the agent doesn't track is
///    operator config drift, not data drift).
/// 2. Re-hash the file via C3's `compute_baseline`. Two-row
///    symlink semantics handled naturally — the drain takes
///    the `is_symlink: false` row for content comparison.
/// 3. Compare new sha256 against `last_baseline` for that path.
///    Equal → no real drift; skip silently (kernel hook fires
///    on every setattr including no-op touches).
/// 4. Apply rate limiter → record `decision_engine_skipped` +
///    `skip_reason` on the persisted entry. Only drift written in a
///    package transaction (`lineage`,
///    [`AuthSessionTracker::is_package_transaction_write`]) is throttled:
///    the buckets are host-wide, so a writer that could spend them could
///    also skip the rules for its own next write (review 76; external
///    audit NN-AUD-284: not under `mandb`, not after the transaction).
///    With no `lineage`, nothing is throttled.
/// 5. Append to drift DB (always, evidence preservation).
/// 6. Push `Event::Fim` onto `outbox` ONLY if rate limiter
///    allowed. The drain loop forwards the outbox to the engine
///    with backpressure (review 75): a full event channel delays
///    an event, it never drops it.
///
/// Returns `Ok(true)` if an event was emitted to the outbox,
/// `Ok(false)` if processing completed without emission (path
/// unknown, no drift, or rate-limited). Errors are propagated
/// for the drain loop to log + continue.
#[allow(clippy::too_many_arguments)] // drain pipeline context; grouping into a struct is a Tappa-9 refactor
pub fn process_drift(
    raw: &FimDriftRaw,
    path_map: &InodePathMap,
    last_baseline: Option<&BaselineEntry>,
    drift_db: &mut impl DriftSink,
    classifier: &DriftClassifier,
    rate_limiter: &DriftRateLimiter,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
    lineage: Option<&AuthSessionTracker>,
    outbox: Option<&mut Vec<Event>>,
) -> Result<bool> {
    process_record(
        raw,
        None,
        path_map,
        last_baseline,
        drift_db,
        classifier,
        rate_limiter,
        watched_paths,
        lineage,
        outbox,
    )
}

/// Lot 352: [`process_drift`] of a ring record — a drift record, or a link
/// record's ([`FimLinkRaw`]) with the new link's path the kernel walked
/// (`link`): a `Linked` event names it as its `dest_path`, the file the
/// watched inode now also is (NN-L-FIM-002 judges it).
#[allow(clippy::too_many_arguments)] // drain pipeline context, as process_drift
pub fn process_record(
    raw: &FimDriftRaw,
    link: Option<&str>,
    path_map: &InodePathMap,
    last_baseline: Option<&BaselineEntry>,
    drift_db: &mut impl DriftSink,
    classifier: &DriftClassifier,
    rate_limiter: &DriftRateLimiter,
    watched_paths: Option<&parking_lot::Mutex<WatchedPathsHandle>>,
    lineage: Option<&AuthSessionTracker>,
    outbox: Option<&mut Vec<Event>>,
) -> Result<bool> {
    let key = InodeKey {
        dev: raw.target_dev,
        ino: raw.target_ino,
    };
    let path = match path_map.lookup(&key) {
        Some(p) => p,
        None => {
            warn!(
                target: "fim.drain",
                target_dev = key.dev,
                target_ino = key.ino,
                "drift event for (dev,ino) not in inode→path map — operator config drift, skipping"
            );
            return Ok(false);
        }
    };
    let op = FimOp::try_from(raw.op).map_err(|e| anyhow!("decoding raw.op: {e}"))?;
    let class = path_map.class_of(&key).unwrap_or(WatchClass::RuntimeChild);
    // The review of #554 (F1): before anything can drop the record — the
    // drain's own sight of a truncation by another writer.
    let truncated_by_another = truncation_seen(raw, op, &key, path_map);

    // BUG-022 — child-leaf reconstruction. When the kernel carried a
    // child leaf (a Create in, or a rename INTO, a watched DIRECTORY),
    // the `path` resolved above is only the bare watched dir — which no
    // child-prefix rule matches (the dead-rule root). Rebuild
    // `dir + "/" + leaf`, normalize a drop-via-rename to Created, mirror
    // the truncated flag for the rules, and enroll the new child inode
    // so its later in-place edits are caught by the write-then-close
    // hook. Events without a child leaf (every non-Create/Rename op, and
    // renames whose dest dir isn't watched) fall through unchanged.
    // External audit NN-AUD-285 (FIMR-011): which file the event is about.
    // The watched inode itself, unless a child is reconstructed below.
    let mut ident = FileIdent {
        key: Some(key),
        is_dir: false,
        moved_in: false,
    };
    let mut child_read = false;
    // Lab PR 225: a leaf in a `Renamed` record names a file renamed INTO a
    // watched directory, unless the kernel marked it as the new name of the
    // watched inode itself (`FIM_RENAME_DEST_LEAF`).
    let moved_in_leaf = raw.child_name[0] != 0
        && (op != FimOp::Renamed || raw.op_flags & FIM_RENAME_DEST_LEAF == 0);
    // Lot 370 (F10-3): a directory watched for the creation of a path of
    // the list (absent at the start) — that creation alone is read; every
    // other record of it is dropped: no event, no drift row, nothing
    // enrolled (an ordinary file created in `/etc`).
    let awaiting_only = class == WatchClass::AwaitParent;
    let (path, op, child_truncated) = if matches!(op, FimOp::Created | FimOp::Renamed)
        && moved_in_leaf
    {
        match reconstruct_child_path(&path, raw) {
            Some(child) => {
                // lot 370: the creation of a path of the list, judged
                // with its writer as a modification of it would be
                let awaited = take_awaited(path_map, &child);
                if awaiting_only && !awaited {
                    return Ok(false);
                }
                let truncated = raw.child_name_flags & FIM_CHILD_TRUNCATED != 0;
                // Read before the enrollment below names the inode by
                // this path.
                ident = child_ident(&child, op == FimOp::Renamed, path_map);
                child_read = true;
                if awaited {
                    if !enroll_path(&child, WatchClass::Configured, path_map, watched_paths) {
                        note_reported(path_map, &child);
                    }
                } else if !enroll_path(&child, WatchClass::RuntimeChild, path_map, watched_paths) {
                    queues(path_map, |q| q.enroll.push(child.clone(), Instant::now()));
                }
                // A rename INTO a watched dir is a drop → present as Created
                // (single userland normalization point; the dir-class rules
                // keep their Created|Modified op-sets unchanged).
                (child, FimOp::Created, truncated)
            }
            None if awaiting_only => return Ok(false),
            None => (path, op, false),
        }
    } else if awaiting_only {
        return Ok(false);
    } else {
        (path, op, false)
    };
    // External audit NN-AUD-122 (FIMP-010): a link or the target behind a
    // watched symlink unlinked, renamed away or replaced — what the watched
    // path reaches may have changed. Its chain is resolved again once the
    // change has landed (the hooks fire before it), watched anew, and the
    // path checked against its baseline, attributed to this writer.
    if class == WatchClass::ChainHop
        && (op == FimOp::Deleted || (op == FimOp::Renamed && !moved_in_leaf))
    {
        queues(path_map, |q| {
            q.chain.push(path.clone(), (Instant::now(), *raw))
        });
        return Ok(false);
    }
    if op == FimOp::Deleted {
        forget_if_gone(&key, &path, path_map, watched_paths);
    }
    // External audit FIMP-005: the watched inode itself renamed (no child
    // leaf: the source was watched). FIMR-004: or replaced by another file
    // renamed over it — checked as a modification once the rename lands.
    if op == FimOp::Renamed && !moved_in_leaf {
        let replaced = (raw.op_flags & FIM_RENAME_REPLACED != 0).then_some(*raw);
        let settled = settle_rename(&key, &path, class, path_map, watched_paths);
        if settled != Settled::NotLanded {
            if let Some(r) = replacement_check(settled, class, replaced, raw) {
                queue_replacement(path_map, &path, &r);
            }
        } else {
            let pending = PendingRename {
                path: path.clone(),
                class,
                since: Instant::now(),
                replaced,
                renamer: *raw,
            };
            queues(path_map, |q| {
                q.rename.push_with(key, pending, |queued, new| {
                    if queued.replaced.is_none() {
                        queued.replaced = new.replaced;
                    }
                    // lot 376: the latest rename of the inode
                    queued.renamer = new.renamer;
                })
            });
        }
    }

    // BUG-012 (v2): a read (`FimOp::Opened`) is NEVER an integrity
    // drift. It must produce zero FIM-DRIFT rows — no drift_db
    // append, no `fim_drift.jsonl` line, no "FIM DRIFT" WARN
    // (`main.rs` silences the WARN for Opened too). The v1 fix masked
    // only a 4-path allowlist; every OTHER watched path's reads
    // (`/etc/nsswitch.conf`, `/etc/pam.d/*`, `/etc/group`,
    // `/usr/bin/dash`, …) still drifted — the boot-time noise this
    // refit kills. The op-level rule replaces the path allowlist.
    //
    // The one carve-out is coverage, not noise: `Opened` on a
    // CREDENTIAL path is the ONLY event source for the cloud-cred /
    // browser / password-manager / GPG-keyring read rules
    // (NN-L-FIM-011..017). Those paths must still emit `Event::Fim`
    // so the engine can evaluate them — but SILENTLY: no drift_db
    // append, no rate-limit accounting, no "FIM DRIFT" line. If a
    // rule fires it raises the alert with proper credential-read
    // framing; the drain stays out of it. `is_credential_path` is
    // derived from the rules' own fragment lists, so the drain
    // forwards exactly — and only — what a rule consumes.
    //
    // Integrity-changing ops (Modified / Created / Deleted / Renamed
    // / Linked) skip this block entirely and flow through unchanged.
    if matches!(op, FimOp::Opened) {
        // Two consumers of a read-open exist: the credential-read rules
        // (NN-L-FIM-011..017, matched by path) and the K3 file-canary
        // detector (matched by inode, published by the canary index
        // rebuilds). Everything else is dropped as non-drift noise.
        let is_canary = path_map.read_forward().contains(&key);
        if !is_canary && !crate::fim::rules::is_credential_path(&path) {
            debug!(
                target: "fim.drain",
                path = %nn_model::log_escape::Escaped(&path),
                "BUG-012 v2: dropping FimOp::Opened on non-credential, non-canary watched path \
                 (a read is not integrity drift; no rule consumes it)"
            );
            return Ok(false);
        }
        // Credential-path read: forward to the rule engine without
        // recording any drift. No drift_db append (keeps it out of
        // fim_drift.jsonl) and no rate limiting (a cred-theft read is
        // high-signal and must not be throttled away). The
        // NN-L-FIM-011..017 rules need only op / path / modifier_comm,
        // so we emit a content-less event and skip the baseline probe.
        debug!(
            target: "fim.drain",
            path = %nn_model::log_escape::Escaped(&path),
            modifier_comm = %nn_model::log_escape::Escaped(comm_to_string(&raw.modifier_comm)),
            canary = is_canary,
            "BUG-012 v2: forwarding FimOp::Opened on credential/canary path to rule engine \
             (silent — not recorded as drift)"
        );
        if let Some(out) = outbox {
            out.push(Event::Fim(FimEvent {
                timestamp_ns: raw.timestamp_ns,
                path: path.clone(),
                op,
                new_sha256: None,
                baseline_sha256: None,
                // Content-less cred-read event: no size delta, and the
                // NN-L-FIM-011..017 rules don't consume exe — leave all None.
                new_size: None,
                baseline_size: None,
                modifier_exe: None,
                modifier_pid: raw.modifier_pid,
                modifier_uid: raw.modifier_uid,
                modifier_comm: comm_to_string(&raw.modifier_comm),
                dest_path: None,
                child_truncated,
                wide_coverage: false,
                owner_uid: None,
                reader_dac_capable: false,
                capability: None,
                attrs: None,
                file_key: ident.key,
                is_dir: false,
                moved_in: ident.moved_in,
                appends_only: false,
                one_writer: false,
                truncated_by_another: false,
                unchanged_since_read: false,
                renamed_away: false,
                // lot 352 (the re-check of #561, N1): the reader's start
                modifier_start: process_start(raw),
            }));
            return Ok(true);
        }
        return Ok(false);
    }

    // Resolve any 1-hop symlink + capture content. For Deleted
    // and Renamed ops the target may be gone; treat the SHA
    // probe as None in that case and let the diff fall to the
    // baseline-side comparison. We keep the chosen non-symlink
    // draft so the post-mod SIZE (`size_bytes`) rides alongside
    // the hash — NN-L-FIM-005's rsyslogd-append exemption needs
    // the size delta to tell an append (grew) from a truncation.
    let content = match op {
        FimOp::Deleted | FimOp::Renamed => None,
        _ => content_after(&path, raw.timestamp_ns),
    };
    // NN-AUD-285: a watched directory's own event (its setattr) is told from
    // a file's. A directory is never hashed, so only an event without
    // content needs the look.
    if content.is_none() && !child_read {
        ident.is_dir = antitamper_bpf::kernel_roots::symlink_metadata(fs_path(&path))
            .is_ok_and(|m| m.is_dir());
    }
    let new_sha256 = content.as_ref().map(|c| c.sha256.clone());
    let new_size = content.as_ref().map(|c| c.size);
    let baseline_sha256 = last_baseline.map(|b| b.sha256.clone());
    // Lot 340: the size this inode had when the drain last read it (an
    // append is a growth since then), else the start's baseline of the path
    // — for a file read for the first time; then this read is the last.
    // The review of #552 (F6): under the file the event is about — a child
    // created in a watched directory is its own inode, not the directory's
    // (`key`, the record's).
    let size_key = ident.key.unwrap_or(key);
    let last_read_size = path_map.last_size(&size_key);
    let baseline_size = last_read_size.or_else(|| last_baseline.map(|b| b.size_bytes));
    // Lot 351 (the review of #559, F1): read smaller than the drain last read
    // (or watched) it — a shrink, whatever the start's baseline says. A log
    // truncated back to its signed baseline's exact content (`truncate -s
    // <baseline size>`: every line written since erased) matched the
    // baseline's SHA and was dropped as a no-op below; NN-L-FIM-005 never ran.
    let shrank_since_read = new_size
        .zip(last_read_size)
        .is_some_and(|(now, last)| now < last);
    // Lot 350 (F2-1): this read finds the very bytes the drain's last read of
    // the file found — the writes this record reports were already in that
    // read (the drain's own re-hash, or the start's baseline, closed the file
    // and so emitted the pending record of writes it had already read)
    let unchanged_since_read = content
        .as_ref()
        .is_some_and(|c| path_map.read_unchanged(&size_key, c.size, &c.sha256));
    // the review of #583 (F1): the drain's check of a file put at a watched
    // path whose file was renamed away ([`replacement_check`])
    let renamed_away = op == FimOp::Modified && raw.op_flags & FIM_RENAMED_AWAY != 0;
    if let Some(c) = &content {
        path_map.note_read(&size_key, c.size, &c.sha256);
    }
    // the review of #554 (N2, lot 348): a size setattr explains a later
    // shrink only when it shrank the file
    note_real_shrink(raw, op, &key, new_size, baseline_size, path_map);

    // Wave 2 (TST-004): the kernel reports a chmod or chown as Modified,
    // and an unchanged hash used to drop it as a no-op below — `chmod u+s`
    // on a watched binary, `chmod o+r /etc/shadow`, left no trace. The
    // baseline holds the mode and ownership too: a change there is drift
    // of its own. Lab PR 229: with the content changed as well (a write
    // and a chmod read together, or a file replaced by one with the
    // set-uid bit) the row stays `Modified` and names the attribute change
    // too: it was dropped, and the set-uid bit left no trace on the row.
    let attrs = match (op, last_baseline, &content) {
        (FimOp::Modified, Some(base), Some(now)) => attr_change(base, now),
        _ => None,
    };
    let content_same = matches!(
        (last_baseline, &content),
        (Some(base), Some(now)) if base.sha256 == now.sha256
    );
    let op = if attrs.is_some() && content_same {
        FimOp::AttrChanged
    } else {
        op
    };

    // Skip if SHA matches baseline (kernel hook fired but
    // content didn't actually change — e.g., `touch -t` on an
    // unchanged file). Deleted/Renamed always counts as drift
    // even if hashes are None on both sides (the file
    // disappeared — operator wants to know).
    //
    // Lot 351 (the review of #559, F1): the baseline is the start's, not the
    // last state seen. A content back to the baseline's that the drain read
    // larger since is a shrink of what it read (`shrank_since_read`), judged
    // with the size it had (`FimEvent::baseline_size`). A same-size return
    // to the baseline restores bytes whose change was judged when read.
    let real_drift = attrs.is_some()
        || shrank_since_read
        || !matches!(
            (&baseline_sha256, &new_sha256),
            (Some(old), Some(new)) if old == new
        );
    // Polish #2 semantics: ONLY suppress no-op events for
    // content-class ops (Modified / Created / Linked). Deleted
    // + Renamed always emit (the file disappeared; operator
    // wants to know). `FimOp::Opened` never reaches here — BUG-012
    // (v2) handles every read above this point — so it needs no
    // entry in this set.
    // Lot 352: never a link made to the watched inode (its record carries
    // the new link's walk, `link`) — a link changes no content (the source's
    // hash is the baseline's by construction), it gives the watched inode a
    // new name, and NN-L-FIM-002 judges where. It was dropped here as a
    // no-op touch (a `content_restored` row on a Critical path), so the
    // rule never saw one. A link made INTO a watched directory (no walk:
    // the directory's record) is judged as before.
    let suppress_on_match =
        matches!(op, FimOp::Modified | FimOp::Created) || (op == FimOp::Linked && link.is_none());
    if !real_drift && suppress_on_match {
        // Lab PR 229: the setattr hook fires before the change lands; the
        // read above may have come first. The event waits for it.
        if op == FimOp::Modified {
            if let Some(seen) = content.as_ref().and_then(|c| c.mark) {
                await_setattr(path_map, key, &path, raw, seen);
            }
        }
        // External audit NN-AUD-121 (FIMP-009): the kernel saw a write, and
        // the re-hash — which runs after it — found the baseline content: a
        // touch, or a write undone before the drain looked (write, use,
        // restore). On a path a Critical rule guards that is not dropped
        // silently: a drift row flagged `content_restored`, kept from the
        // rules (no verdict on content that matches), counted per path.
        // Everywhere else the no-op suppression against touch noise stays.
        if crate::fim::rules::is_critical_rule_path(&path) {
            let restored = note_content_restored(&path);
            if restored.is_power_of_two() {
                warn!(
                    target: "fim.drain",
                    path = %nn_model::log_escape::Escaped(&path),
                    ?op,
                    modifier_pid = raw.modifier_pid,
                    modifier_comm = %nn_model::log_escape::Escaped(comm_to_string(&raw.modifier_comm)),
                    restored_writes = restored,
                    "FIM: a write on a critical path left its content as baselined — recorded \
                     as content_restored (a touch, or a change undone before the re-hash)"
                );
            }
            let draft = FimDriftDraft {
                path: path.clone(),
                op,
                baseline_sha256: baseline_sha256.clone(),
                new_sha256: new_sha256.clone(),
                modifier_pid: raw.modifier_pid,
                modifier_uid: raw.modifier_uid,
                modifier_comm: comm_to_string(&raw.modifier_comm),
                severity: classifier.classify(op, &path),
                decision_engine_skipped: true,
                skip_reason: CONTENT_RESTORED.to_string(),
                attrs: None,
            };
            if let Err(e) = drift_db.append_drift(draft).context("append to drift DB") {
                report_evidence_loss(&path, &e);
            }
            return Ok(false);
        }
        debug!(
            target: "fim.drain",
            path = %nn_model::log_escape::Escaped(&path),
            ?op,
            "no-op drift: sha256 unchanged for content-class op, skipping"
        );
        return Ok(false);
    }

    let severity = classifier.classify(op, &path);
    // Review 76: the §6.5 buckets are host-wide. Spent by anyone, they
    // made the next writer's drift skip the rules: 60 throwaway files in
    // /etc/cron.d, then a real drop-in, and NN-L-FIM-007 never ran. They
    // now pace only the burst source they were sized for, a package
    // transaction (whose writes the rules log, not kill, anyway); every
    // other write reaches the rules. The journal and the detection store
    // have their own per-rule budget (`detection_budget`).
    // External audit NN-AUD-284: the package carve-out's own test — the
    // package managers proper, during their transaction.
    // R12b (R-F): the drain reads the record after the fact
    // (`AsOf::Live`, `/proc` on a cache miss), as before.
    let package_managed = lineage.is_some_and(|l| {
        l.is_package_transaction_write(
            raw.modifier_pid,
            crate::posture::lineage::AsOf::live(raw.timestamp_ns),
        )
    });
    let (skipped, skip_reason) = if package_managed {
        match rate_limiter.try_consume(severity) {
            Ok(()) => (false, String::new()),
            Err(reason) => (true, reason),
        }
    } else {
        (false, String::new())
    };

    let draft = FimDriftDraft {
        path: path.clone(),
        op,
        baseline_sha256: baseline_sha256.clone(),
        new_sha256: new_sha256.clone(),
        modifier_pid: raw.modifier_pid,
        modifier_uid: raw.modifier_uid,
        modifier_comm: comm_to_string(&raw.modifier_comm),
        severity,
        decision_engine_skipped: skipped,
        skip_reason: skip_reason.clone(),
        attrs,
    };
    // External audit FIMP-006: evidence and detection are separate. A drift
    // log that cannot be written (disk full, a rotation or protection
    // fault) used to return here, before the event reached the rules —
    // silencing every FIM rule on every watched path at once.
    if let Err(e) = drift_db.append_drift(draft).context("append to drift DB") {
        report_evidence_loss(&path, &e);
    }

    if skipped {
        info!(
            target: "fim.drain",
            path = %nn_model::log_escape::Escaped(&path),
            severity = ?severity,
            skip_reason,
            "drift suppressed by rate limit — audit chain still recorded"
        );
        return Ok(false);
    }

    if let Some(out) = outbox {
        // Polish #3: resolve the rename dest path via InodePathMap.
        // Populated only when raw.dest_dev + raw.dest_ino are non-
        // zero (the kernel-side fim_rename_observe sets them when
        // it can extract a dest inode from the rename's dentry
        // args) AND the dest inode is in the userland map. Misses
        // fall back to None and the NN-L-FIM-010 rule's dest-side
        // matcher skips silently — the rule still fires on src-side
        // matches.
        // Lab PR 225: the file's new path, not the directory it went to.
        let dest_path = if matches!(op, FimOp::Renamed) && raw.dest_ino != 0 {
            rename_destination(raw, &path, path_map)
        } else if op == FimOp::Linked {
            // lot 352: the new link's path, from the kernel's walk
            link.map(str::to_string)
        } else {
            None
        };
        let fe = FimEvent {
            timestamp_ns: raw.timestamp_ns,
            path: path.clone(),
            op,
            new_sha256: new_sha256.and_then(|h| decode_sha_hex(&h)),
            baseline_sha256: baseline_sha256.and_then(|h| decode_sha_hex(&h)),
            new_size,
            baseline_size,
            // Best-effort `/proc/<pid>/exe` of the writer. Feeds the
            // NN-L-FIM-005 rsyslogd-append exemption; a miss (writer
            // already exited, PID reused, unreadable link) leaves it
            // None → the rule falls through and still fires. Lot 344: a
            // writer gone that executed nothing since its fork is read
            // from the kernel's fork record the record carried
            // ([`writer_exe`]).
            // The review of #554 (F1): of the process that started at the
            // record's writer start only ([`writer_exe_of`]).
            modifier_exe: writer_exe_of(raw, lineage),
            modifier_pid: raw.modifier_pid,
            modifier_uid: raw.modifier_uid,
            modifier_comm: comm_to_string(&raw.modifier_comm),
            dest_path,
            child_truncated,
            wide_coverage: false,
            owner_uid: None,
            reader_dac_capable: false,
            capability: None,
            attrs,
            file_key: ident.key,
            is_dir: ident.is_dir,
            moved_in: ident.moved_in,
            appends_only: appends_only(raw, op),
            one_writer: one_writer(raw, op),
            truncated_by_another,
            unchanged_since_read,
            renamed_away,
            modifier_start: process_start(raw),
        };
        // lot 347: a login record's packaged writer, read while it runs —
        // lot 373: else as the kernel recorded it at the write
        read_login_unit_writer(&fe, raw.modifier_start, Path::new("/proc"), Path::new("/"));
        kernel_login_unit_writer(&fe, raw, Path::new("/"), Path::new("/sys/fs/cgroup"));
        // lot 373: a bait created with no record of its writer, judged on
        // its content
        if nn_core::fim::unknown_writer::writer_unknown(&fe)
            && nn_core::fim::baits::bait_content(&fe.path).is_some()
        {
            nn_core::fim::unknown_writer::keep(&fe, holds_own_bait(&fe));
        }
        out.push(Event::Fim(fe));
    }
    Ok(true)
}

/// Lot 344 (the alpha's false positives): a `Modified` seen at close whose
/// kernel record says every write since the file's last record was an
/// `O_APPEND` write by the record's process ([`FIM_WRITE_APPEND_ONLY`] and
/// [`FIM_WRITE_ONE_WRITER`]) — `FimEvent::appends_only`.
fn appends_only(raw: &FimDriftRaw, op: FimOp) -> bool {
    const BOTH: u8 = FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER;
    op == FimOp::Modified && raw.op_flags & BOTH == BOTH
}

/// Lot 2.8j (the review of #690, F4a): a `Modified` whose kernel record says
/// one writer made every write since the inode's last record
/// ([`FIM_WRITE_ONE_WRITER`], `O_APPEND` or not) — `FimEvent::one_writer`.
fn one_writer(raw: &FimDriftRaw, op: FimOp) -> bool {
    op == FimOp::Modified && raw.op_flags & FIM_WRITE_ONE_WRITER != 0
}

/// The review of #554 (F1): the kernel's record that ANOTHER process changed
/// the file's size by a setattr while this `Modified`'s writes were pending
/// ([`FIM_WRITE_TRUNCATED_BY_ANOTHER`]), with that truncation's own record
/// read by the drain before it, from another writer's pid — the size the
/// drain reads smaller is that truncation's, judged on its own record
/// (`FimEvent::truncated_by_another`). A size setattr's record
/// ([`FIM_SETATTR_SIZE`]) is noted once the drain has read the file
/// SMALLER than before it ([`note_real_shrink`]; the review of #554, N2,
/// lot 348); every other `Modified` takes the note, so a truncation answers
/// for the inode's next record only. Not a proof by itself that the writer
/// appended: NN-L-FIM-005's carve-out also needs `appends_only`.
fn truncation_seen(raw: &FimDriftRaw, op: FimOp, key: &InodeKey, path_map: &InodePathMap) -> bool {
    if op != FimOp::Modified {
        return false;
    }
    if raw.op_flags & FIM_SETATTR_SIZE != 0 {
        return false;
    }
    let seen = path_map.take_truncation(key);
    raw.op_flags & FIM_WRITE_TRUNCATED_BY_ANOTHER != 0
        && seen.is_some_and(|pid| pid != raw.modifier_pid)
}

/// The review of #554 (N2, lot 348): a size setattr's record
/// ([`FIM_SETATTR_SIZE`]) is noted for [`truncation_seen`] only when the
/// drain read the file smaller (`new_size`) than the size it had before
/// (`before`: the drain's last read, else the baseline's) — a real shrink.
/// A same-size `ftruncate` or an extension by another process explains no
/// later collapse; a size the drain could not read notes nothing (the
/// record is then judged as a shrink: fail closed).
fn note_real_shrink(
    raw: &FimDriftRaw,
    op: FimOp,
    key: &InodeKey,
    new_size: Option<u64>,
    before: Option<u64>,
    path_map: &InodePathMap,
) {
    if op == FimOp::Modified
        && raw.op_flags & FIM_SETATTR_SIZE != 0
        && new_size.zip(before).is_some_and(|(n, b)| n < b)
    {
        path_map.note_truncation(key, raw.modifier_pid);
    }
}

/// Lot 352 (the re-check of #561, N1): the start of the process the record
/// names, when the kernel said it — an open's reader and a write seen at close
/// (`modifier_start`), else a process that executed nothing since its fork
/// (its fork record's `fork_start`); 0 otherwise.
fn process_start(raw: &FimDriftRaw) -> u64 {
    if raw.modifier_start != 0 {
        raw.modifier_start
    } else {
        raw.fork_start
    }
}

/// The review of #554 (F1): the executable of the record's writer. A write
/// seen at close carries its writer's start (`modifier_start`): the record
/// leaves the kernel when the file closes, its writer may be gone, and its
/// pid then names another process — an `rsyslogd` started at that pid lent
/// its image to a log's shrink (NN-L-FIM-005's carve-out). So
/// `/proc/<pid>/exe` is read only while `/proc/<pid>/stat` shows that start
/// (read before and after the link), else the lineage's records of that
/// process ([`writer_exe`]). A record without a start (any other) reads
/// `/proc` as before: it left the kernel at the writer's own call.
fn writer_exe_of(raw: &FimDriftRaw, lineage: Option<&AuthSessionTracker>) -> Option<String> {
    let pid = raw.modifier_pid;
    if raw.modifier_start == 0 {
        return resolve_pid_exe(pid)
            .or_else(|| writer_exe(raw, lineage))
            .or_else(|| image_named_by_identity(raw, Path::new("/")).map(str::to_string));
    }
    let same = || {
        crate::response::proc_ref::proc_start_ticks(pid)
            .is_some_and(|t| crate::response::proc_ref::started_at(t, raw.modifier_start))
    };
    if same() {
        if let Some(exe) = resolve_pid_exe(pid).filter(|_| same()) {
            return Some(exe);
        }
    }
    writer_exe(raw, lineage)
        .or_else(|| image_named_by_identity(raw, Path::new("/")).map(str::to_string))
}

/// Lot 373: the packaged images a FIM rule's exemption names its writer by
/// — the rsyslog daemon (NN-L-FIM-005's FP-1) and `systemd-update-utmp`
/// (NN-L-FIM-019's login machinery).
fn named_writer_images() -> impl Iterator<Item = &'static str> {
    nn_core::fim::rules::RSYSLOGD_EXES
        .iter()
        .chain(nn_core::fim::unit_writers::UTMP_IMAGES)
        .copied()
}

/// Lot 373 (the rc7 soak: rsyslogd's last flush at the host's shutdown,
/// NN-L-FIM-005 High — its `/proc` gone, its exec older than the agent):
/// the writer's image as the kernel recorded it AT ITS WRITE (the record's
/// `writer_exe_dev`, `writer_exe_ino`: `mm->exe_file`) named, when it is
/// one of [`named_writer_images`] — the host's file at that path under
/// `host_root`, a regular file root's and writable by no one else, in a
/// directory root's and writable by no one else ([`is_packaged_image`]).
/// Read only once `/proc` and the lineage named none (the writer gone). A
/// copy, another file at the path since, another mount namespace's file:
/// `None`.
fn image_named_by_identity(raw: &FimDriftRaw, host_root: &Path) -> Option<&'static str> {
    image_named_among(raw, host_root, named_writer_images(), 0)
}

/// [`image_named_by_identity`] among `images`, their files `owner`'s (root:
/// 0; a test's own uid).
fn image_named_among(
    raw: &FimDriftRaw,
    host_root: &Path,
    mut images: impl Iterator<Item = &'static str>,
    owner: u32,
) -> Option<&'static str> {
    if raw.writer_exe_ino == 0 {
        return None;
    }
    images.find(|p| {
        is_packaged_image(
            host_root,
            p,
            (raw.writer_exe_dev, raw.writer_exe_ino),
            owner,
        )
    })
}

/// Lot 373: `path` under `host_root` is the file whose kernel identity is
/// `image` (the device in the kernel's form, the inode) — a regular file
/// owned by `owner` (root) and writable by no one else, in a directory
/// owned by `owner` and writable by no one else.
fn is_packaged_image(host_root: &Path, path: &str, image: (u64, u64), owner: u32) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let file = host_root.join(path.trim_start_matches('/'));
    let root_only = |m: &std::fs::Metadata| m.uid() == owner && m.permissions().mode() & 0o022 == 0;
    let Ok(m) = antitamper_bpf::kernel_roots::metadata(&file) else {
        return false;
    };
    let dir_ok = file.parent().is_some_and(|d| {
        antitamper_bpf::kernel_roots::metadata(d).is_ok_and(|d| d.is_dir() && root_only(&d))
    });
    m.is_file()
        && root_only(&m)
        && dir_ok
        && (crate::fim::attach::stat_dev_to_kernel_dev(m.dev()), m.ino()) == image
}

/// Lot 373: where the cgroup v2 id a write recorded is now.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CgroupNow {
    /// The cgroup's path from the hierarchy's root (`/system.slice/x.service`).
    At(String),
    /// No directory of the hierarchy has that id (removed: the kernel never
    /// gives an id twice in a boot).
    Gone,
    /// Not read (no id, the hierarchy unreadable, the walk past its cap).
    Unread,
}

/// Lot 373: the most directories [`cgroup_now`] looks at.
const CGROUP_WALK_MAX: usize = 4096;
/// Lot 373: the deepest [`cgroup_now`] goes below the root. The review of
/// #580 (F4): a user manager's units are at depth 5
/// (`/user.slice/user-1000.slice/user@1000.service/app.slice/<unit>`), a
/// container's below them — the walk reads every level there is (the
/// directory cap bounds it); this only bounds a hierarchy deeper than any
/// systemd lays out, which is then not read.
const CGROUP_WALK_DEPTH: usize = 32;

/// The review of #580 (F4): a look at a cgroup directory failed for another
/// reason than its removal (`ENOENT`, `ENOTDIR`: removed since it was listed,
/// with every cgroup below it) — what it holds is not known.
fn walk_failed(e: &std::io::Error) -> bool {
    !matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR))
}

/// Lot 373: the cgroup v2 directory whose inode number (its cgroup id) is
/// `id`, under the hierarchy at `root` (`/sys/fs/cgroup`, or its `unified`
/// mount on a hybrid host) — found, or surely gone (the whole hierarchy
/// walked, within its caps, every directory read: the review of #580, F4),
/// or not read.
fn cgroup_now(root: &Path, id: u64) -> CgroupNow {
    use std::os::unix::fs::MetadataExt;
    if id == 0 {
        return CgroupNow::Unread;
    }
    let root =
        if antitamper_bpf::kernel_roots::exists(root.join("cgroup.controllers")).unwrap_or(false) {
            root.to_path_buf()
        } else {
            root.join("unified")
        };
    let Ok(top) = antitamper_bpf::kernel_roots::symlink_metadata(&root) else {
        return CgroupNow::Unread;
    };
    if top.ino() == id {
        return CgroupNow::At("/".to_string());
    }
    let mut looked = 0usize;
    let mut level = vec![(root, String::new())];
    for _ in 0..CGROUP_WALK_DEPTH {
        let mut next = Vec::new();
        for (dir, cg) in level {
            let names = match antitamper_bpf::kernel_roots::read_dir(&dir) {
                Ok(names) => names,
                Err(e) if walk_failed(&e) => return CgroupNow::Unread,
                Err(_) => continue,
            };
            for name in names {
                let path = dir.join(&name);
                let m = match antitamper_bpf::kernel_roots::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) if walk_failed(&e) => return CgroupNow::Unread,
                    Err(_) => continue,
                };
                if !m.is_dir() {
                    continue;
                }
                looked += 1;
                if looked > CGROUP_WALK_MAX {
                    return CgroupNow::Unread;
                }
                let cgroup = format!("{cg}/{}", name.to_string_lossy());
                if m.ino() == id {
                    return CgroupNow::At(cgroup);
                }
                next.push((path, cgroup));
            }
        }
        if next.is_empty() {
            return CgroupNow::Gone;
        }
        level = next;
    }
    CgroupNow::Unread
}

/// Lot 373: what NN-L-FIM-019 is told of a login record's writer whose
/// unit's cgroup was removed before the drain read it (`unit_writers::keep`).
const UTMP_UNIT_GONE: &str = "a unit of the packaged systemd-update-utmp, its cgroup removed when \
                              its process exited";

/// Lot 373 (the rc7 soak: `systemd-update-utmp`'s shutdown record on
/// Debian 12, NN-L-FIM-019 High with a `would have: KillProcess` — lot 347's
/// read of the writer's `/proc` came after it exited, as it does whenever
/// the drain is slower than a process of a few milliseconds): a login
/// record's write judged on what the KERNEL recorded at the write, when
/// [`read_login_unit_writer`] found no writer to read. The unit's name is
/// kept for NN-L-FIM-019 (which still asks for an append of whole records)
/// when every fact holds:
///
/// - the writer's image at its write is the host's packaged
///   `systemd-update-utmp` ([`is_packaged_image`]: its device and inode);
/// - it wrote as root, and was the file's only writer since its last
///   record (the kernel's `FIM_WRITE_ONE_WRITER`: one process — its pid and
///   start — running one image at every write; a rewrite by another
///   process, or by the same process before it executed the packaged
///   binary, clears it — the review of #580, F3);
/// - its cgroup at the write (`writer_cgroup`) is now one of the unit's
///   (`/system.slice/systemd-update-utmp.service`), or no cgroup any more:
///   a oneshot's cgroup is removed as its `ExecStop=` process exits, at
///   the shutdown this record is. A cgroup still there that is not the
///   unit's — a session's scope (`sudo systemd-update-utmp`), another
///   service — keeps the High kill, as does a cgroup not read.
///
/// Residual, said: root that runs the packaged binary itself — in a cgroup
/// it removes before the read, or in the unit's (the writer has exited, so
/// lot 277's mark of where it started is not read) — has its writes kept
/// when the file grew by whole records; with a library preloaded into it
/// (`LD_PRELOAD`), code injected by `ptrace`, or the image's identity taken
/// with `prctl(PR_SET_MM_EXE_FILE)` (`CAP_SYS_RESOURCE`, observable), those
/// writes can rewrite a record in place before the append, and NN-L-FIM-019
/// does not see it.
fn kernel_login_unit_writer(
    fe: &FimEvent,
    raw: &FimDriftRaw,
    host_root: &Path,
    cgroup_root: &Path,
) {
    kernel_login_unit_writer_owned(fe, raw, (host_root, 0), cgroup_root);
}

/// [`kernel_login_unit_writer`], the packaged files `owner`'s (root: 0; a
/// test's own uid).
fn kernel_login_unit_writer_owned(
    fe: &FimEvent,
    raw: &FimDriftRaw,
    (host_root, owner): (&Path, u32),
    cgroup_root: &Path,
) {
    use nn_core::fim::unit_writers as uw;
    if fe.op != FimOp::Modified
        || !uw::LOGIN_RECORDS.contains(&fe.path.as_str())
        || uw::unit_of(fe).is_some()
        || raw.modifier_uid != 0
        || raw.op_flags & FIM_WRITE_ONE_WRITER == 0
        || raw.writer_exe_ino == 0
    {
        return;
    }
    let image = (raw.writer_exe_dev, raw.writer_exe_ino);
    if !uw::UTMP_IMAGES
        .iter()
        .any(|p| is_packaged_image(host_root, p, image, owner))
    {
        return;
    }
    let unit = match cgroup_now(cgroup_root, raw.writer_cgroup) {
        CgroupNow::At(cgroup) => {
            match uw::unit_writer(nn_core::posture::daemon_data::system_service(&cgroup), true) {
                Some(unit) => unit,
                None => return,
            }
        }
        CgroupNow::Gone => UTMP_UNIT_GONE,
        CgroupNow::Unread => return,
    };
    uw::keep(fe, unit);
}

/// Lot 344: the image of a writer gone before its record was judged
/// (`/proc` read nothing), as the lineage holds it at the record's time:
/// its exec record, or — a writer that executed nothing since its fork —
/// its forker's exec, from the kernel's fork record the drift record
/// carried ([`teach_fork`] taught it first). `None` when neither is known.
/// The review of #554 (F1): of the process that started at the record's
/// writer start, when it carries one — a later holder of the pid is not it.
fn writer_exe(raw: &FimDriftRaw, lineage: Option<&AuthSessionTracker>) -> Option<String> {
    let as_of = crate::posture::lineage::AsOf::judged(raw.timestamp_ns);
    let id = if raw.modifier_start == 0 {
        lineage?.exec_identity(raw.modifier_pid, as_of)?
    } else {
        lineage?.recorded_identity_started(raw.modifier_pid, raw.modifier_start, as_of)?
    };
    Some(id.exe.to_string_lossy().into_owned())
}

/// Lot 344 (the alpha's false positives): the writer's fork records the
/// kernel carried in `raw` (`fork_ppid`: a process that executed nothing
/// since its fork) taught to `lineage` before the record is judged — as the
/// open sensor's pump does since lot 340: a drift judged after the writer
/// exited is judged on its forker's lineage, not as a writer of unknown
/// lineage.
pub(crate) fn teach_fork(raw: &FimDriftRaw, lineage: Option<&AuthSessionTracker>) {
    let Some(l) = lineage.filter(|_| raw.fork_ppid != 0) else {
        return;
    };
    // the forker's own record first; its uid not known, the writer's taken;
    // its forker's start not carried
    if raw.fork_pppid != 0 {
        l.ingest_kernel_fork(
            raw.fork_ppid,
            raw.fork_parent_start,
            (raw.fork_pppid, 0),
            raw.modifier_uid,
            raw.timestamp_ns,
        );
    }
    // lot 360 (the review of #568, F1): the forker's start, carried for a
    // forker that never executed either (0 otherwise: not checked)
    l.ingest_kernel_fork(
        raw.modifier_pid,
        raw.fork_start,
        (raw.fork_ppid, raw.fork_parent_start),
        raw.modifier_uid,
        raw.timestamp_ns,
    );
}

/// The review of #556 (F6): the process at `dir` (`/proc/<pid>`) started no
/// later than `at_ns` (a record's time, the kernel's monotonic clock) —
/// `stat`'s start (field 22: boot-clock ticks, the tick's floor) against it
/// plus the time the host spent suspended. A process that started after the
/// write cannot have made it: the writer exited and its pid was handed out
/// again (`ns_last_pid` steers the next fork) before the drain read it.
/// Same-tick reuse (10 ms) is not told apart, and the record's time is its
/// release's (the last close): a descriptor another process holds open
/// past the writer's exit lets a pid reused before that close pass. Lot
/// 348: a record seen at close carries its writer's start
/// (`modifier_start`, #554), which [`read_login_unit_writer`] compares
/// instead ([`started_as`]); this check stays for a record without one.
fn started_by(dir: &Path, at_ns: u64) -> bool {
    use nn_core::posture::host::PostureHost;
    let Ok(stat) = crate::state_read::read_state(dir.join("stat")) else {
        return false;
    };
    crate::bpf_crossview::user_space_start_ns(&stat, crate::known_system_prog::clk_tck())
        .is_some_and(|start| {
            start <= at_ns.saturating_add(crate::chain_host_linux::LinuxHost::suspended_ns())
        })
}

/// Lot 348 (lot 347's F6 residual): the process at `dir` (`/proc/<pid>`)
/// started when the record's writer did (`start_ns`, the kernel's
/// `task->start_time` of the writer's leader, carried by a record seen at
/// close: `FimDriftRaw::modifier_start`) — `stat`'s start within two ticks
/// and the host's suspended time ([`crate::response::proc_ref::started_at`]).
/// A writer that exited while another process held the file open past its
/// exit, its pid handed out again before that close, is no longer the
/// process there.
fn started_as(dir: &Path, start_ns: u64) -> bool {
    crate::state_read::read_state(dir.join("stat"))
        .ok()
        .and_then(|stat| crate::response::proc_ref::stat_start_ticks(&stat))
        .is_some_and(|t| crate::response::proc_ref::started_at(t, start_ns))
}

/// Lot 347 (`nn_core::fim::unit_writers`): at a write of a login record
/// (wtmp, btmp), whether its writer is the host's packaged
/// `systemd-update-utmp` — the device and inode of `/proc/<pid>/exe`, the
/// kernel's link to the image it runs (no path walked in its mount
/// namespace), against the packaged file under the host's root — placed in
/// that unit's own cgroup (`/proc/<pid>/cgroup`'s placing cgroup); read
/// now, while the writer runs (at the host's shutdown its exec may not be
/// in the lineage when the write is judged), and kept for NN-L-FIM-019 when
/// both hold.
///
/// Lot 348: `writer_start` is the record's `modifier_start` (0: none) — the
/// process at the pid must be the one that started then, before and after
/// its image and cgroup are read ([`started_as`]); without it, one started
/// no later than the write ([`started_by`]).
fn read_login_unit_writer(fe: &FimEvent, writer_start: u64, proc_root: &Path, host_root: &Path) {
    use nn_core::fim::unit_writers as uw;
    use std::os::unix::fs::MetadataExt;
    if fe.op != FimOp::Modified
        || fe.modifier_pid == 0
        || !uw::LOGIN_RECORDS.contains(&fe.path.as_str())
    {
        return;
    }
    let dir = proc_root.join(fe.modifier_pid.to_string());
    // the review of #556 (F6), lot 348: the process at the pid now is the
    // writer — the one that started at the writer's start, else one started
    // no later than the write
    let is_writer = || {
        if writer_start != 0 {
            started_as(&dir, writer_start)
        } else {
            started_by(&dir, fe.timestamp_ns)
        }
    };
    if !is_writer() {
        return;
    }
    let Ok(image) = antitamper_bpf::kernel_roots::metadata(dir.join("exe")) else {
        return;
    };
    let id = (image.dev(), image.ino());
    let packaged = uw::UTMP_IMAGES.iter().any(|p| {
        antitamper_bpf::kernel_roots::metadata(host_root.join(p.trim_start_matches('/')))
            .is_ok_and(|m| (m.dev(), m.ino()) == id)
    });
    if !packaged {
        return;
    }
    let Ok(text) = crate::state_read::read_state(dir.join("cgroup")) else {
        return;
    };
    let service = nn_core::posture::lineage::placing_cgroup(&text)
        .and_then(nn_core::posture::daemon_data::system_service);
    // lot 348: still the writer after the reads (its pid not reused
    // meanwhile)
    if !is_writer() {
        return;
    }
    if let Some(unit) = uw::unit_writer(service, packaged) {
        uw::keep(fe, unit);
    }
}

/// Lot 352: one record of the FIM ring — a [`FimDriftRaw`], or a
/// [`FimLinkRaw`] (told apart by its size: the ring carries both), whose
/// walk becomes the new link's absolute path
/// ([`crate::sensors::open_sensor::walk_path`]).
fn decode_record(
    bytes: &[u8],
    mounts: &mut crate::sensors::open_sensor::MountTable,
) -> std::result::Result<(FimDriftRaw, Option<String>), bytemuck::PodCastError> {
    if bytes.len() == std::mem::size_of::<FimLinkRaw>() {
        let link = bytemuck::try_from_bytes::<FimLinkRaw>(bytes)?;
        let path = crate::sensors::open_sensor::walk_path(
            &link.path,
            link.path_n,
            link.path_truncated != 0,
            (link.root_dev, link.root_ino),
            mounts,
        );
        return Ok((kernel_record(link.drift), Some(path)));
    }
    Ok((
        kernel_record(*bytemuck::try_from_bytes::<FimDriftRaw>(bytes)?),
        None,
    ))
}

/// The review of #583 (F1): a record the kernel sent, without the bits only
/// the drain sets ([`FIM_RENAMED_AWAY`]: its own check of a rename away).
fn kernel_record(mut raw: FimDriftRaw) -> FimDriftRaw {
    raw.op_flags &= !FIM_RENAMED_AWAY;
    raw
}

/// Lab PR 225: where a watched file was renamed to — `dir/leaf`. The kernel
/// names the destination directory (`dest_dev`/`dest_ino`); NN-L-FIM-010
/// used to match that directory's path, so `x → x.locked` never fired. The
/// directory is the watched one the map names, or the source's own (a
/// rename in place, the encrypt-and-rename loop: the directory itself is
/// rarely watched). The leaf is the one the kernel carried
/// (`FIM_RENAME_DEST_LEAF`), else the entry of that directory that now holds
/// the renamed inode (an older eBPF object, or a leaf cut at
/// `FIM_CHILD_NAME_LEN`). `None` when neither can be found: a rename to an
/// unwatched directory elsewhere.
fn rename_destination(raw: &FimDriftRaw, src: &str, path_map: &InodePathMap) -> Option<String> {
    let dir_key = InodeKey {
        dev: raw.dest_dev,
        ino: raw.dest_ino,
    };
    let dir = path_map.lookup(&dir_key).or_else(|| {
        let parent = Path::new(src).parent()?.to_str()?;
        let parent = if parent.is_empty() { "/" } else { parent };
        matches!(key_for_path(&fs_path(parent)), Ok(k) if k == dir_key).then(|| parent.to_string())
    })?;
    let carried = raw.op_flags & FIM_RENAME_DEST_LEAF != 0
        && raw.child_name[0] != 0
        && raw.child_name_flags & FIM_CHILD_TRUNCATED == 0;
    if carried {
        if let Some(p) = reconstruct_child_path(&dir, raw) {
            return Some(p);
        }
    }
    let leaf = entry_holding(&dir, raw.target_ino)?;
    Some(format!("{}/{}", dir.trim_end_matches('/'), leaf))
}

/// Lab PR 225: entries of a directory read when looking for a renamed inode.
const RENAME_SCAN_MAX: usize = 65_536;

/// Lab PR 225: the name, as the drain spells it ([`leaf_display`]), of the
/// entry of `dir` whose inode number is `ino`.
fn entry_holding(dir: &str, ino: u64) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::DirEntryExt;
    let entries = std::fs::read_dir(fs_path(dir)).ok()?;
    entries
        .take(RENAME_SCAN_MAX)
        .flatten()
        .find(|e| e.ino() == ino)
        .map(|e| leaf_display(e.file_name().as_bytes()))
}

/// External audit NN-AUD-285 (FIMR-011): the file a FIM event is about
/// ([`FimEvent::file_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdent {
    key: Option<InodeKey>,
    is_dir: bool,
    moved_in: bool,
}

/// NN-AUD-285: the file a child created in (or moved into, `moved_in`) a
/// watched directory is, read at its path. The hooks fire before the
/// operation: the name may not hold the file yet, or hold it no more (a
/// temporary file renamed on), and then the file is not told. An inode
/// the map already names by this very path is the file the operation
/// replaces, still there (a rename over it not landed yet): not told
/// either.
fn child_ident(child: &str, moved_in: bool, path_map: &InodePathMap) -> FileIdent {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = antitamper_bpf::kernel_roots::symlink_metadata(fs_path(child)) else {
        return FileIdent {
            key: None,
            is_dir: false,
            moved_in,
        };
    };
    let key = InodeKey {
        dev: crate::fim::attach::stat_dev_to_kernel_dev(meta.dev()),
        ino: meta.ino(),
    };
    let replaced = path_map.lookup(&key).as_deref() == Some(child);
    FileIdent {
        key: (!replaced).then_some(key),
        is_dir: meta.is_dir(),
        moved_in,
    }
}

/// External audit NN-AUD-121 (FIMP-009): the `skip_reason` of a drift row
/// whose re-hash found the baseline content on a critical path.
pub const CONTENT_RESTORED: &str = "content_restored";

/// External audit NN-AUD-121 (FIMP-009): writes seen on each critical path
/// whose re-hash found the baseline content, since boot (at most
/// [`RESTORED_PATHS_MAX`] paths; the count starts over beyond). Returns the
/// count for `path`, this one included.
fn note_content_restored(path: &str) -> u64 {
    static RESTORED: LazyLock<parking_lot::Mutex<HashMap<String, u64>>> =
        LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));
    let mut counts = RESTORED.lock();
    if counts.len() >= RESTORED_PATHS_MAX && !counts.contains_key(path) {
        counts.clear();
    }
    let n = counts.entry(path.to_string()).or_insert(0);
    *n += 1;
    *n
}
const RESTORED_PATHS_MAX: usize = 1024;

/// The mode, owner or group of `now` where they differ from `base`.
fn attr_change(base: &BaselineEntry, now: &Content) -> Option<FileAttrChange> {
    // A baseline row whose mode does not parse cannot be compared: no
    // attribute drift is claimed from it.
    let mode_before = parse_mode(&base.mode)?;
    let change = FileAttrChange {
        mode_before,
        mode_after: now.mode,
        uid_before: base.uid,
        uid_after: now.uid,
        gid_before: base.gid,
        gid_after: now.gid,
    };
    (change.mode_before != change.mode_after || change.owner_changed()).then_some(change)
}

/// A baseline mode, `"0o4755"`.
fn parse_mode(mode: &str) -> Option<u32> {
    u32::from_str_radix(mode.strip_prefix("0o")?, 8).ok()
}

/// External audit FIMP-006: drift the agent detected but could not
/// record. Logged at ERROR once a minute with the count since, never
/// silently.
fn report_evidence_loss(path: &str, error: &anyhow::Error) {
    static LOST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static LAST_REPORT: parking_lot::Mutex<Option<std::time::Instant>> =
        parking_lot::Mutex::new(None);
    let lost = LOST.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let mut last = LAST_REPORT.lock();
    if last.is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(60)) {
        return;
    }
    *last = Some(std::time::Instant::now());
    tracing::error!(
        target: "fim.drain",
        path,
        error = %format!("{error:#}"),
        lost_since_boot = lost,
        "FIM EVIDENCE LOSS: fim_drift.jsonl cannot be written — drift still reaches the \
         rules, but is not recorded"
    );
}

fn comm_to_string(comm: &[u8]) -> String {
    let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    String::from_utf8_lossy(&comm[..end]).into_owned()
}

/// Best-effort resolve of a writer PID's `/proc/<pid>/exe` for
/// [`FimEvent::modifier_exe`]. Kernel-resolved symlink (never `comm`,
/// which is `prctl(PR_SET_NAME)`-spoofable). Returns `None` when the
/// process has already exited, the link is unreadable, or the path is
/// non-UTF-8 — every miss is fail-open for detection (the consuming
/// NN-L-FIM-005 exemption only ever SUPPRESSES on a positive match, so
/// a miss means the rule still fires). Racy by nature (PID may be reused
/// between the kernel event and this read); the exemption layers a uid
/// and size-delta check on top so a stale resolution alone can't
/// silence a real truncation.
fn resolve_pid_exe(pid: u32) -> Option<String> {
    antitamper_bpf::kernel_roots::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

// ── async drain loop (Tappa 9 C8) ──────────────────────────────────

/// Tappa 9 C8 — async tokio task that drains the `FS_FIM_EVENTS`
/// ringbuf and feeds each event through [`process_drift`]. Mirrors
/// the [`crate::sensors::multiplexer::pump`] pattern (AsyncFd<RingBuf>
/// → poll readable → drain iterator). One task is spawned at agent
/// boot from [`crate::main`] post-attach; the task lifetime equals
/// the agent's.
///
/// The drain takes ownership of the [`FimDriftDb`] writer because
/// per-event appends are serialised through it — single-writer DB
/// invariant matches the recompute-task contract from C7. The
/// [`BaselineCache`] (Tappa 9 polish #2) lets process_drift
/// compare the kernel-observed event against the previously-
/// baselined SHA, suppressing no-op events (`touch -t`,
/// permission-set-to-same-value) before they hit the drift log.
/// The recompute task puts each new entry in the cache before its row
/// is written (`BaselineDb::append_cached`, lab PR 229), so on-disk and
/// in-memory views stay consistent: no event meets a baseline row that
/// the cache does not hold yet.
///
/// The `event_tx` is the event bus
/// [`crate::sensors::SensorMultiplexer`] funnels its events into;
/// `Event::Fim(FimEvent)` lands alongside `ProcessSpawn` /
/// `FsProtectDenial` so the existing main-loop `process_event`
/// path picks them up without changes. Lab PR 267 (R12a): in the file
/// queue, where a drift waits for room as it did on the one channel
/// (review 75) while a full queue drops new `FileOpen`s.
#[allow(clippy::too_many_arguments)]
pub async fn drain_loop(
    rb: aya::maps::ring_buf::RingBuf<aya::maps::MapData>,
    inode_map: std::sync::Arc<InodePathMap>,
    baseline_cache: std::sync::Arc<BaselineCache>,
    drift_db: std::sync::Arc<parking_lot::Mutex<FimDriftDb>>,
    classifier: std::sync::Arc<DriftClassifier>,
    rate_limiter: std::sync::Arc<DriftRateLimiter>,
    watched_paths: Option<std::sync::Arc<parking_lot::Mutex<WatchedPathsHandle>>>,
    lineage: AuthSessionTracker,
    event_tx: crate::sensors::bus::BusSender,
    // Lot 280c: the sensor self-test's child — its record is no drift
    self_test: Option<crate::telemetry_probe::SelfTestTag>,
) -> std::io::Result<()> {
    let mut async_fd = crate::async_fd::register(rb)?;
    info!(
        target: "fim.drain",
        baseline_cache_entries = baseline_cache.len(),
        "fim drain loop: ready"
    );
    // Events for the engine, forwarded as soon as they are made, with
    // backpressure. `try_send` dropped them when the channel was full, and a
    // flood of events (an unprivileged loop of reads was enough) filled it:
    // the FIM kill rules never saw a persistence write (review 75).
    let mut outbox: Vec<Event> = Vec::new();
    // Lot 352: a link record's walk is mapped to its mount point as the open
    // sensor's records are.
    let mut mounts = crate::sensors::open_sensor::MountTable::load();
    // External audit NN-AUD-119 / NN-AUD-120: the periodic steps, each at
    // most once per period however often the loop turns.
    let mut retry_pacer = Pacer::new(RETRY_EVERY);
    let mut returns_pacer = Pacer::new(AWAITING_RETURN_EVERY);
    let mut gc_pacer = Pacer::new(CHILD_GC_EVERY);
    // the first sweep a period after boot
    let _ = returns_pacer.due(Instant::now());
    let _ = gc_pacer.due(Instant::now());
    // Lot 370 (F10-3): the directories of the paths absent at the start
    // watched for their creation from now, not from the first look.
    // (A first look reports no file: one found is waited on a look.)
    if awaiting_returns(&inode_map) {
        off_the_runtime(|| appeared_paths(inode_map.as_ref(), watched_paths.as_deref()));
    }
    // One event through the pipeline: the baseline looked up by the watched
    // path, the hash and the rules' input built off the runtime's threads,
    // the drift log locked for its append only (external audit FIMP-003).
    let check = |raw: &FimDriftRaw, link: Option<&str>, outbox: &mut Vec<Event>| -> Result<bool> {
        // lot 344: the writer's fork records, before anything of the record
        // is judged
        teach_fork(raw, Some(&lineage));
        let last_baseline = inode_map
            .lookup(&InodeKey {
                dev: raw.target_dev,
                ino: raw.target_ino,
            })
            .and_then(|p| baseline_cache.get_content(&p));
        off_the_runtime(|| {
            process_record(
                raw,
                link,
                inode_map.as_ref(),
                last_baseline.as_ref(),
                &mut drift_db.as_ref(),
                classifier.as_ref(),
                rate_limiter.as_ref(),
                watched_paths.as_deref(),
                Some(&lineage),
                Some(outbox),
            )
        })
    };
    loop {
        let now = Instant::now();
        // Review 58: while children wait for their file to appear, wake up
        // every few milliseconds to retry them. External audit NN-AUD-119:
        // at most once per RETRY_EVERY (it ran after every emitted event),
        // and its `stat`s off the runtime's threads.
        let waiting = if retry_pacer.due(now) {
            off_the_runtime(|| {
                retry_pending_enrollments(inode_map.as_ref(), watched_paths.as_deref())
            })
            .waiting
        } else {
            retries_waiting(&inode_map)
        };
        // External audit FIMP-005: a file back at a watched path it was
        // renamed away from is watched again and checked as a creation.
        // NN-AUD-122: so is a symlinked path whose target is back.
        if awaiting_returns(&inode_map) && returns_pacer.due(now) {
            let back = off_the_runtime(|| {
                // lot 369: the paths of the list absent at the start, there
                // now; lot 370 (F10-3): a file of them that appeared with no
                // record of its creation is checked as one
                let mut back = appeared_paths(inode_map.as_ref(), watched_paths.as_deref()).created;
                back.extend(returned_paths(inode_map.as_ref(), watched_paths.as_deref()));
                back.extend(repaired_chains(
                    inode_map.as_ref(),
                    watched_paths.as_deref(),
                ));
                back
            });
            for key in back {
                if let Err(e) = check(&returned_raw(key), None, &mut outbox) {
                    warn!(target: "fim.drain", error = %format!("{e:#}"), "drift check of a returned file failed");
                }
            }
        }
        // External audit NN-AUD-120: runtime children whose file is gone.
        if gc_pacer.due(now) {
            let gone = off_the_runtime(|| {
                gc_runtime_children(inode_map.as_ref(), watched_paths.as_deref())
            });
            if gone > 0 {
                debug!(target: "fim.drain", gone, "runtime children gone from disk no longer watched");
            }
        }
        // External audit FIMR-004: files renamed over watched ones, landed.
        for raw in replacement_raws(&inode_map) {
            if let Err(e) = check(&raw, None, &mut outbox) {
                warn!(target: "fim.drain", error = %format!("{e:#}"), "drift check of a replaced file failed");
            }
        }
        for event in outbox.drain(..) {
            if event_tx.send(event).await.is_err() {
                warn!(target: "fim.drain", "event channel closed — Event::Fim not delivered");
            }
        }
        let wake_after = if waiting {
            RETRY_EVERY
        } else if awaiting_returns(&inode_map) {
            AWAITING_RETURN_EVERY
        } else {
            CHILD_GC_EVERY
        };
        let mut guard = match tokio::time::timeout(wake_after, async_fd.readable_mut()).await {
            Ok(g) => g?,
            Err(_) => continue,
        };
        let inner = guard.get_inner_mut();
        let mut drained = 0u32;
        let mut more = false;
        while let Some(item) = inner.next() {
            drained += 1;
            let bytes: &[u8] = item.as_ref();
            let (raw, link) = match decode_record(bytes, &mut mounts) {
                Ok(r) => r,
                Err(e) => {
                    warn!(
                        target: "fim.drain",
                        expected = std::mem::size_of::<FimDriftRaw>(),
                        expected_link = std::mem::size_of::<FimLinkRaw>(),
                        got = bytes.len(),
                        error = %e,
                        "ringbuf entry rejected"
                    );
                    continue;
                }
            };
            // Drop the iterator item so the slot is released before
            // we call into the rest-of-the-world (process_drift may
            // hash the file, which can take milliseconds). Owning
            // `raw` by value already disconnected from the borrow.
            let _ = item; // keep clippy happy + readable

            // Lot 280c: the sensor self-test's create in the probe
            // directory — the event its tap takes, and nothing else: no
            // baseline, hash, enrollment, rule or signed drift row (the
            // export never carries it).
            if self_test
                .as_ref()
                .is_some_and(|t| t.skip(raw.modifier_pid, raw.timestamp_ns))
            {
                outbox.push(self_test_event(&raw, &inode_map));
            } else if let Err(e) = check(&raw, link.as_deref(), &mut outbox) {
                warn!(
                    target: "fim.drain",
                    error = %format!("{e:#}"),
                    "process_drift error — event dropped, drain continues"
                );
            }
            // Forward at once: under a flood of reads the ring never runs
            // empty, and an event held for the end of the batch would wait
            // for the flood to stop.
            if !outbox.is_empty() || drained >= DRAIN_TURN {
                more = true;
                break;
            }
        }
        // Records still queued: stay ready so the next turn reads them at once.
        if !more {
            guard.clear_ready();
        }
        drop(guard);
        for event in outbox.drain(..) {
            if event_tx.send(event).await.is_err() {
                warn!(target: "fim.drain", "event channel closed — Event::Fim not delivered");
            }
        }
        if drained == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }
}

/// Lot 280c: the sensor self-test's FIM record as the event its tap takes
/// — the watched directory's path and the child's name, its op and its
/// modifier; nothing read from the file.
fn self_test_event(raw: &FimDriftRaw, inode_map: &InodePathMap) -> Event {
    let dir = inode_map
        .lookup(&InodeKey {
            dev: raw.target_dev,
            ino: raw.target_ino,
        })
        .unwrap_or_default();
    let path = reconstruct_child_path(&format!("{dir}/"), raw).unwrap_or(dir);
    Event::Fim(FimEvent {
        timestamp_ns: raw.timestamp_ns,
        path,
        op: FimOp::try_from(raw.op).unwrap_or(FimOp::Modified),
        new_sha256: None,
        baseline_sha256: None,
        new_size: None,
        baseline_size: None,
        modifier_exe: None,
        modifier_pid: raw.modifier_pid,
        modifier_uid: raw.modifier_uid,
        modifier_comm: comm_to_string(&raw.modifier_comm),
        dest_path: None,
        child_truncated: false,
        wide_coverage: false,
        owner_uid: None,
        reader_dac_capable: false,
        capability: None,
        attrs: None,
        file_key: None,
        is_dir: false,
        moved_in: false,
        appends_only: false,
        one_writer: false,
        truncated_by_another: false,
        unchanged_since_read: false,
        renamed_away: false,
        modifier_start: 0,
    })
}

/// Records read per drain turn at most before the loop yields.
const DRAIN_TURN: u32 = 4096;

/// External audit FIMP-003: the content hash of each path, with when it
/// began (CLOCK_MONOTONIC, the kernel events' clock). An event that
/// happened before a hash of its path began is answered by that hash: the
/// file it saw was already the one read. Each event is still checked and
/// attributed on its own; a burst of events on one large file (up to 512
/// MiB is hashed) no longer costs one hash each, which kept the drain —
/// the only reader of the kernel's ring — behind while the ring filled.
static HASHED: std::sync::Mutex<Option<HashMap<String, Hashed>>> = std::sync::Mutex::new(None);
const HASHED_MAX: usize = 4096;
/// The LSM hooks fire just before the change they report: a hash that
/// began within this margin after an event may have read the file before
/// the change landed, and does not answer for it.
const HASH_REUSE_MARGIN_NS: u64 = 50_000_000;

#[derive(Clone)]
struct Hashed {
    began_ns: u64,
    /// The file's content and attributes, `None` when it could not be read.
    content: Option<Content>,
}

/// A watched file as the drain re-read it after an event.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Content {
    /// SHA-256, lowercase hex.
    sha256: String,
    size: u64,
    /// `st_mode & 0o7777`, owner and group (Wave 2, TST-004).
    mode: u32,
    uid: u32,
    gid: u32,
    /// Lab PR 229: what a `stat` showed just before the read.
    mark: Option<ChangeMark>,
}

/// Lab PR 229: what a `stat` of a watched file (its final target) shows of
/// its last change. The inode change time moves with every chmod, chown,
/// truncate and write; the mode, owner and size are compared too, for a
/// change within the clock tick of the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChangeMark {
    ino: u64,
    ctime: i64,
    ctime_nsec: i64,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
}

fn change_mark(path: &str) -> Option<ChangeMark> {
    use std::os::unix::fs::MetadataExt;
    let m = antitamper_bpf::kernel_roots::metadata(fs_path(path)).ok()?;
    Some(ChangeMark {
        ino: m.ino(),
        ctime: m.ctime(),
        ctime_nsec: m.ctime_nsec(),
        mode: m.mode(),
        uid: m.uid(),
        gid: m.gid(),
        size: m.size(),
    })
}

/// The content of `path` as of an event at `event_ns`: the last hash when
/// it began after the event, else a new one.
fn content_after(path: &str, event_ns: u64) -> Option<Content> {
    if let Ok(cache) = HASHED.lock() {
        if let Some(h) = cache.as_ref().and_then(|c| c.get(path)) {
            if event_ns != 0 && event_ns + HASH_REUSE_MARGIN_NS <= h.began_ns {
                return h.content.clone();
            }
        }
    }
    let began_ns = monotonic_ns();
    // Lab PR 229: taken before the read, so a change landing during it is
    // a change since.
    let mark = change_mark(path);
    let content = match compute_baseline(&fs_path(path)) {
        Ok(drafts) => drafts.into_iter().find(|d| !d.is_symlink).map(|d| Content {
            mode: parse_mode(&d.mode).unwrap_or(0),
            sha256: d.sha256,
            size: d.size_bytes,
            uid: d.uid,
            gid: d.gid,
            mark,
        }),
        Err(e) => {
            debug!(
                target: "fim.drain",
                path = %nn_model::log_escape::Escaped(&path),
                error = %e,
                "compute_baseline failed during drift re-hash; emitting with new_sha256=None"
            );
            None
        }
    };
    if let Ok(mut cache) = HASHED.lock() {
        let cache = cache.get_or_insert_with(HashMap::new);
        if cache.len() >= HASHED_MAX {
            cache.clear();
        }
        cache.insert(
            path.to_string(),
            Hashed {
                began_ns,
                content: content.clone(),
            },
        );
    }
    content
}

/// CLOCK_MONOTONIC in ns: `bpf_ktime_get_ns`'s clock.
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid clock id and a timespec to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn decode_sha_hex(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_str).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

// ── tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn fresh_signing_key(dir: &TempDir) -> AgentSigningKey {
        let key_path = dir.path().join("agent.sig.key");
        AgentSigningKey::load_or_bootstrap(&key_path).unwrap()
    }

    fn fake_raw(dev: u64, ino: u64, op: u8) -> FimDriftRaw {
        FimDriftRaw {
            timestamp_ns: 1_700_000_000_000_000_000,
            target_dev: dev,
            target_ino: ino,
            modifier_pid: 12345,
            modifier_uid: 0,
            modifier_comm: *b"dpkg\0\0\0\0\0\0\0\0\0\0\0\0",
            op,
            op_flags: 0,
            _pad: [0u8; 6],
            // Polish #3 defaults — non-Rename events leave the
            // dest pair zeroed; rename-specific tests construct
            // FimDriftRaw directly with non-zero dest values.
            dest_dev: 0,
            dest_ino: 0,
            // BUG-022 defaults — no child leaf unless a dir-drop
            // test seeds child_name explicitly.
            child_name: [0u8; common::wire::FIM_CHILD_NAME_LEN],
            child_name_flags: 0,
            _pad2: [0u8; 7],
            // Lot 344: a writer with an exec record of its own
            fork_ppid: 0,
            fork_pppid: 0,
            fork_start: 0,
            fork_parent_start: 0,
            modifier_start: 0,
            writer_exe_dev: 0,
            writer_exe_ino: 0,
            writer_cgroup: 0,
        }
    }

    /// BUG-022 #1 — reconstruction MUST be driven by the REAL wire
    /// shape: a `FimDriftRaw` keyed on a watched DIRECTORY inode with
    /// the dropped leaf in `child_name`. Feeding a pre-baked full child
    /// path — the exact thing that hid BUG-022 (green tests on a path
    /// the live pipeline never produces) — is forbidden. Asserts the
    /// emitted event carries `dir/leaf` (so the child-prefix rules
    /// match), op is normalized to Created, and the dropped child is
    /// enrolled into the InodePathMap on the fly.
    #[test]
    fn bug022_reconstructs_child_path_from_dir_key_plus_leaf() {
        let dir = TempDir::new().unwrap();
        let signing = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            signing,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();

        // A real watched DIRECTORY + a child dropped into it, so enroll
        // + re-hash operate on real inodes.
        let watched_dir = dir.path().join("systemd-system");
        std::fs::create_dir(&watched_dir).unwrap();
        let child = watched_dir.join("evil.service");
        std::fs::write(&child, b"[Service]\nExecStart=/tmp/x\n").unwrap();
        let dir_str = watched_dir.to_string_lossy().into_owned();

        // The pipeline shape: target is the DIR inode (arbitrary key
        // here), child leaf carried inline. NOT a pre-baked full path.
        let dir_key = InodeKey {
            dev: 0x1234,
            ino: 99,
        };
        let path_map = InodePathMap::new();
        path_map.insert(dir_key, dir_str.clone());

        let mut raw = fake_raw(dir_key.dev, dir_key.ino, FimOp::Created as u8);
        let leaf = b"evil.service";
        raw.child_name[..leaf.len()].copy_from_slice(leaf);

        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let mut out: Vec<Event> = Vec::new();
        let emitted = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &classifier,
            &rate_limiter,
            None,
            None,
            Some(&mut out),
        )
        .unwrap();

        assert!(emitted, "a drop into a watched dir must emit");
        let ev = match out.remove(0) {
            Event::Fim(fe) => fe,
            other => panic!("expected Event::Fim, got {other:?}"),
        };
        assert_eq!(ev.path, format!("{dir_str}/evil.service"));
        assert_eq!(ev.op, FimOp::Created, "create/rename into dir → Created");
        assert!(!ev.child_truncated);
        // On-the-fly enroll: the dropped child is now resolvable by its
        // own inode, so a later in-place edit (write-then-close) lands.
        let child_key = key_for_path(&child).unwrap();
        assert!(
            path_map.lookup(&child_key).is_some(),
            "dropped child must be enrolled into the InodePathMap"
        );
    }

    /// Review 58: the create event of a dropped child can be handled before
    /// the file exists at its final path; the child waits and is enrolled
    /// once it appears.
    #[test]
    fn child_handled_before_it_exists_is_enrolled_when_it_appears() {
        let dir = TempDir::new().unwrap();
        let signing = fresh_signing_key(&dir);
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            signing,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let watched_dir = dir.path().join("cron.d");
        std::fs::create_dir(&watched_dir).unwrap();
        let dir_key = InodeKey { dev: 0x77, ino: 7 };
        let path_map = InodePathMap::new();
        path_map.insert(dir_key, watched_dir.to_string_lossy().into_owned());
        let mut raw = fake_raw(dir_key.dev, dir_key.ino, FimOp::Created as u8);
        let leaf = b"late-drop";
        raw.child_name[..leaf.len()].copy_from_slice(leaf);
        process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            None,
        )
        .unwrap();
        // The file appears only now: the retry enrolls it.
        let child = watched_dir.join("late-drop");
        std::fs::write(&child, b"* * * * * root true\n").unwrap();
        let key = key_for_path(&child).unwrap();
        assert!(path_map.lookup(&key).is_none());
        retry_pending_enrollments(&path_map, None);
        assert_eq!(
            path_map.lookup(&key).as_deref(),
            Some(child.to_string_lossy().as_ref()),
            "the late child must be enrolled by the retry"
        );
    }

    /// Review 57: a Deleted event for a file that is gone forgets its inode
    /// (the filesystem reuses the number for unrelated files); one for a
    /// file still in place (refused unlink, another hard link) keeps it.
    #[test]
    fn deleted_watched_file_forgets_its_inode_only_when_gone() {
        let dir = TempDir::new().unwrap();
        let signing = fresh_signing_key(&dir);
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            signing,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let path_map = InodePathMap::new();

        let kept = dir.path().join("still-here.conf");
        std::fs::write(&kept, b"x").unwrap();
        let kept_key = key_for_path(&kept).unwrap();
        path_map.insert(kept_key, kept.to_string_lossy().into_owned());
        let gone = dir.path().join("dropped.conf");
        std::fs::write(&gone, b"y").unwrap();
        let gone_key = key_for_path(&gone).unwrap();
        path_map.insert(gone_key, gone.to_string_lossy().into_owned());
        std::fs::remove_file(&gone).unwrap();

        for key in [kept_key, gone_key] {
            let raw = fake_raw(key.dev, key.ino, FimOp::Deleted as u8);
            process_drift(
                &raw,
                &path_map,
                None,
                &mut drift_db,
                &classifier,
                &rate_limiter,
                None,
                None,
                None,
            )
            .unwrap();
        }
        assert!(
            path_map.lookup(&kept_key).is_some(),
            "a file still in place stays watched"
        );
        assert!(
            path_map.lookup(&gone_key).is_none(),
            "a deleted file's inode is forgotten"
        );
    }

    /// BUG-022 #2 — a truncated child leaf (kernel filled the buffer +
    /// set the flag for a >63-byte name) sets `FimEvent::child_truncated`
    /// so the suffix-rules (FIM-021/023) still fire when the extension
    /// was lost to truncation. Again: driven by the wire record, not a
    /// synthetic path.
    #[test]
    fn bug022_truncated_child_leaf_sets_event_flag() {
        let dir = TempDir::new().unwrap();
        let signing = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            signing,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();

        let dir_str = dir.path().to_string_lossy().into_owned();
        let dir_key = InodeKey {
            dev: 0x1234,
            ino: 7,
        };
        let path_map = InodePathMap::new();
        path_map.insert(dir_key, dir_str.clone());

        let mut raw = fake_raw(dir_key.dev, dir_key.ino, FimOp::Created as u8);
        // Whole buffer filled, no NUL, truncated flag set — the kernel's
        // shape for a leaf longer than the inline buffer.
        raw.child_name = [b'a'; common::wire::FIM_CHILD_NAME_LEN];
        raw.child_name_flags = FIM_CHILD_TRUNCATED;

        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let mut out: Vec<Event> = Vec::new();
        let emitted = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &classifier,
            &rate_limiter,
            None,
            None,
            Some(&mut out),
        )
        .unwrap();

        assert!(emitted);
        let ev = match out.remove(0) {
            Event::Fim(fe) => fe,
            other => panic!("expected Event::Fim, got {other:?}"),
        };
        assert!(ev.child_truncated, "truncated leaf must flag the event");
        assert!(ev.path.starts_with(&format!("{dir_str}/")));
    }

    /// Lot 280c: the sensor self-test's create in the probe directory is
    /// the event its tap takes — the directory's path and the child's
    /// name, its op and its modifier; nothing of a drift (no hash, no
    /// baseline).
    #[test]
    fn the_self_test_s_record_is_its_event_and_no_drift() {
        let map = InodePathMap::new();
        let key = InodeKey { dev: 0x77, ino: 7 };
        map.insert_as(key, "/run/northnarrow/probe".into(), WatchClass::Configured);
        let mut raw = raw_with_leaf(b"0123456789abcdef.fim");
        raw.modifier_pid = 4242;
        raw.timestamp_ns = 99;
        match self_test_event(&raw, &map) {
            Event::Fim(f) => {
                assert_eq!(f.path, "/run/northnarrow/probe/0123456789abcdef.fim");
                assert_eq!(f.op, FimOp::Created);
                assert_eq!((f.modifier_pid, f.timestamp_ns), (4242, 99));
                assert!(f.new_sha256.is_none() && f.baseline_sha256.is_none());
            }
            other => panic!("{other:?}"),
        }
    }

    fn raw_with_leaf(leaf: &[u8]) -> FimDriftRaw {
        let mut raw = fake_raw(0x77, 7, FimOp::Created as u8);
        raw.child_name[..leaf.len()].copy_from_slice(leaf);
        raw
    }

    /// External audit NN-AUD-291 (FIMP-012): the leaf was decoded lossily
    /// (U+FFFD), a name no file has. It is kept as bytes: a UTF-8 name is
    /// itself (backslashes included), any other is spelled with `\xNN` and
    /// `\\`, distinct names stay distinct, and the spelling leads back to
    /// the bytes. An empty leaf, `.`, `..` and a slash are refused.
    #[test]
    fn reconstruct_child_path_rejects_dot_dot_and_keeps_raw_bytes() {
        let child = |leaf: &[u8]| reconstruct_child_path("/etc/cron.d/", &raw_with_leaf(leaf));
        for refused in [&b""[..], b".", b"..", b"a/b"] {
            assert_eq!(child(refused), None, "{refused:?}");
        }
        assert_eq!(child(b"job").as_deref(), Some("/etc/cron.d/job"));
        assert_eq!(
            child(b"mnt-data\\x2dvol.mount").as_deref(),
            Some("/etc/cron.d/mnt-data\\x2dvol.mount"),
            "a UTF-8 name is itself"
        );
        assert_eq!(child(b"ev\xffil").as_deref(), Some("/etc/cron.d/ev\\xffil"));
        assert_ne!(child(b"ev\xffil"), child(b"ev\xfeil"));
        assert_eq!(
            child(b"a\\\xc3").as_deref(),
            Some("/etc/cron.d/a\\\\\\xc3"),
            "a backslash in a name that is not UTF-8 is doubled"
        );
        for name in [&b"ev\xffil"[..], b"a\\\xc3", b"\xe2\x82", b"x\\xff\xff"] {
            assert_eq!(
                leaf_bytes(&leaf_display(name)).as_deref(),
                Some(name),
                "{name:?}"
            );
        }
        // Text the escape did not produce is not decoded.
        for text in [
            "job",
            "mnt-data\\x2dvol.mount",
            "\\xc3\\xa9",
            "a\\q",
            "a\\x+f\\xff",
        ] {
            assert_eq!(leaf_bytes(text), None, "{text:?}");
        }
    }

    /// External audit NN-AUD-291 (FIMP-012): a file dropped into a watched
    /// directory under a name that is not UTF-8 is enrolled by its own
    /// bytes, hashed, kept by the sweep of children gone, and its later
    /// in-place edit is reported under the escaped name. On the code before,
    /// the lossy path did not exist: no enrollment, no hash, no edit.
    #[test]
    fn a_child_with_a_non_utf8_name_is_watched_and_its_edit_reported() {
        use sha2::Digest as _;
        use std::os::unix::ffi::OsStrExt;
        let dir = TempDir::new().unwrap();
        let signing = fresh_signing_key(&dir);
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            signing,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let watched_dir = dir.path().join("cron.d");
        std::fs::create_dir(&watched_dir).unwrap();
        let dir_str = watched_dir.to_string_lossy().into_owned();
        let leaf = b"ev\xffil";
        let file = watched_dir.join(std::ffi::OsStr::from_bytes(leaf));
        std::fs::write(&file, b"* * * * * root true\n").unwrap();
        let shown = format!("{dir_str}/ev\\xffil");

        let dir_key = InodeKey { dev: 0x77, ino: 7 };
        let path_map = InodePathMap::new();
        path_map.insert(dir_key, dir_str.clone());
        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let mut run = |raw: &FimDriftRaw| {
            let mut out = Vec::new();
            assert!(
                process_drift(
                    raw,
                    &path_map,
                    None,
                    &mut drift_db,
                    &classifier,
                    &rate_limiter,
                    None,
                    None,
                    Some(&mut out),
                )
                .unwrap()
            );
            match out.remove(0) {
                Event::Fim(fe) => fe,
                other => panic!("expected Event::Fim, got {other:?}"),
            }
        };
        let sha = |bytes: &[u8]| -> [u8; 32] { sha2::Sha256::digest(bytes).into() };

        let mut created = fake_raw(dir_key.dev, dir_key.ino, FimOp::Created as u8);
        created.child_name[..leaf.len()].copy_from_slice(leaf);
        let ev = run(&created);
        assert_eq!(ev.path, shown);
        assert_eq!(ev.op, FimOp::Created);
        assert_eq!(
            ev.new_sha256,
            Some(sha(b"* * * * * root true\n")),
            "hashed by its bytes"
        );
        let key = key_for_path(&file).unwrap();
        assert_eq!(
            path_map.lookup(&key).as_deref(),
            Some(shown.as_str()),
            "enrolled at once, not queued for a path that does not exist"
        );

        std::fs::write(&file, b"* * * * * root true\n* * * * * root id\n").unwrap();
        let ev = run(&fake_raw(key.dev, key.ino, FimOp::Modified as u8));
        assert_eq!(ev.path, shown);
        assert_eq!(ev.op, FimOp::Modified);
        assert_eq!(
            ev.new_sha256,
            Some(sha(b"* * * * * root true\n* * * * * root id\n"))
        );
        assert_eq!(
            gc_runtime_children(&path_map, None),
            0,
            "a child still there is not swept"
        );

        // A UTF-8 file spelled like the escape is the one under that name.
        let literal = watched_dir.join("ev\\xffil");
        std::fs::write(&literal, b"x").unwrap();
        assert_eq!(fs_path(&shown).as_ref(), literal.as_path());
        std::fs::remove_file(&literal).unwrap();
        assert_eq!(fs_path(&shown).as_ref(), file.as_path());
    }

    /// Wave 2 (TST-004): `chmod u+s` on a watched file leaves its content
    /// as it was; the drain used to drop the event as a no-op touch. A
    /// mode or owner that differs from the baseline is drift of its own;
    /// the same mode and owner is still the no-op it was.
    #[test]
    fn a_mode_change_with_unchanged_content_is_attribute_drift() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = TempDir::new().unwrap();
        let signing = fresh_signing_key(&dir);
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            signing,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let file = dir.path().join("sshd");
        std::fs::write(&file, b"ELF binary").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = file.to_string_lossy().into_owned();
        let drafts = compute_baseline(&file).unwrap();
        let meta = std::fs::metadata(&file).unwrap();
        let mut baseline = dummy_baseline(&path, &drafts[0].sha256);
        baseline.mode = "0o755".to_string();
        baseline.uid = meta.uid();
        baseline.gid = meta.gid();

        let key = InodeKey {
            dev: 0x1234,
            ino: 77,
        };
        let path_map = InodePathMap::new();
        path_map.insert(key, path.clone());
        let raw = fake_raw(key.dev, key.ino, FimOp::Modified as u8);
        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let run = |db: &mut FimDriftDb| {
            let mut out: Vec<Event> = Vec::new();
            let emitted = process_drift(
                &raw,
                &path_map,
                Some(&baseline),
                db,
                &classifier,
                &rate_limiter,
                None,
                None,
                Some(&mut out),
            )
            .unwrap();
            (emitted, out)
        };

        // touch: same content, same mode — the no-op it always was
        let (emitted, out) = run(&mut drift_db);
        assert!(!emitted && out.is_empty(), "an unchanged file is no drift");

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let (emitted, mut out) = run(&mut drift_db);
        assert!(emitted, "a set-uid bit is drift");
        let Event::Fim(ev) = out.remove(0) else {
            panic!("expected Event::Fim")
        };
        assert_eq!(ev.op, FimOp::AttrChanged);
        let attrs = ev.attrs.expect("what changed rides on the event");
        assert_eq!((attrs.mode_before, attrs.mode_after), (0o755, 0o4755));
        assert!(attrs.grants_privilege());
        assert_eq!(ev.new_sha256, ev.baseline_sha256, "content unchanged");
        // and on the signed row
        let text = std::fs::read_to_string(dir.path().join("drift.jsonl")).unwrap();
        let row: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert_eq!(row["op"], FimOp::AttrChanged as u8);
        assert_eq!(row["attrs"]["mode_after"], 0o4755);
    }

    /// A watched `sshd` (0755) with its baseline, a drift log and the
    /// inode map naming it, for the lab PR 229 tests.
    struct SetattrFixture {
        dir: TempDir,
        file: std::path::PathBuf,
        path: String,
        key: InodeKey,
        baseline: BaselineEntry,
        path_map: InodePathMap,
        drift_db: FimDriftDb,
    }

    impl SetattrFixture {
        fn new() -> Self {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let dir = TempDir::new().unwrap();
            let signing = fresh_signing_key(&dir);
            let drift_db = FimDriftDb::open(
                &dir.path().join("drift.jsonl"),
                signing,
                [0u8; 16],
                std::sync::Arc::new(crate::chainlog::NoProtection),
                crate::chainlog::RotationConfig::default(),
            )
            .unwrap();
            let file = dir.path().join("sshd");
            std::fs::write(&file, b"ELF binary").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
            let path = file.to_string_lossy().into_owned();
            let drafts = compute_baseline(&file).unwrap();
            let meta = std::fs::metadata(&file).unwrap();
            let mut baseline = dummy_baseline(&path, &drafts[0].sha256);
            baseline.mode = "0o755".to_string();
            baseline.uid = meta.uid();
            baseline.gid = meta.gid();
            // the real inode: a re-check names the file by its path
            let key = key_for_path(&file).unwrap();
            let path_map = InodePathMap::new();
            path_map.insert(key, path.clone());
            Self {
                dir,
                file,
                path,
                key,
                baseline,
                path_map,
                drift_db,
            }
        }

        fn check(&mut self, raw: &FimDriftRaw) -> (bool, Vec<Event>) {
            let mut out: Vec<Event> = Vec::new();
            let emitted = process_drift(
                raw,
                &self.path_map,
                Some(&self.baseline),
                &mut self.drift_db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                None,
                None,
                Some(&mut out),
            )
            .unwrap();
            (emitted, out)
        }

        fn rows(&self) -> Vec<serde_json::Value> {
            std::fs::read_to_string(self.dir.path().join("drift.jsonl"))
                .unwrap_or_default()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
    }

    /// Lab PR 229: the `inode_setattr` hook fires before the change lands.
    /// A drain that re-read the file first found it as baselined and
    /// dropped the event as a no-op touch: a `chmod u+s` left no trace.
    /// The event now waits for the change, and is checked as its writer's
    /// modification once a `stat` shows it: the set-uid bit is recorded.
    #[test]
    fn a_setattr_read_before_it_lands_is_recorded_once_it_lands() {
        use std::os::unix::fs::PermissionsExt;
        let mut fx = SetattrFixture::new();
        let raw = fake_raw(fx.key.dev, fx.key.ino, FimOp::Modified as u8);
        // the re-read comes first: nothing to see yet
        let (emitted, out) = fx.check(&raw);
        assert!(!emitted && out.is_empty() && fx.rows().is_empty());
        assert_eq!(
            queues(&fx.path_map, |q| q.setattr.len()),
            1,
            "the event waits"
        );
        // a look before anything landed keeps it waiting
        std::thread::sleep(RETRY_EVERY + Duration::from_millis(1));
        assert!(retry_pending_enrollments(&fx.path_map, None).waiting);
        assert!(replacement_raws(&fx.path_map).is_empty());
        // the chmod lands
        std::fs::set_permissions(&fx.file, std::fs::Permissions::from_mode(0o4755)).unwrap();
        std::thread::sleep(2 * RETRY_EVERY + Duration::from_millis(1));
        let pass = retry_pending_enrollments(&fx.path_map, None);
        assert!(!pass.waiting && pass.examined == 1, "{pass:?}");
        let raws = replacement_raws(&fx.path_map);
        assert_eq!(raws.len(), 1);
        let (emitted, mut out) = fx.check(&raws[0]);
        assert!(emitted);
        let Event::Fim(ev) = out.remove(0) else {
            panic!("expected Event::Fim")
        };
        assert_eq!(ev.op, FimOp::AttrChanged);
        assert_eq!(ev.path, fx.path);
        assert_eq!(ev.modifier_pid, raw.modifier_pid, "the writer of the event");
        let attrs = ev.attrs.expect("what changed");
        assert_eq!((attrs.mode_before, attrs.mode_after), (0o755, 0o4755));
        let rows = fx.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["op"], FimOp::AttrChanged as u8);
        assert_eq!(rows[0]["attrs"]["mode_after"], 0o4755);
        assert_eq!(queues(&fx.path_map, |q| q.setattr.len()), 0);
    }

    /// Lab PR 229: a setattr that changes nothing (a touch, a chmod to the
    /// same mode, one refused) waits out [`ENROLL_RETRY_FOR`] and goes,
    /// recorded nowhere, as before; and one wait per inode.
    #[test]
    fn a_setattr_that_changes_nothing_is_let_go() {
        let mut fx = SetattrFixture::new();
        let raw = fake_raw(fx.key.dev, fx.key.ino, FimOp::Modified as u8);
        for _ in 0..3 {
            let (emitted, _) = fx.check(&raw);
            assert!(!emitted);
        }
        assert_eq!(
            queues(&fx.path_map, |q| q.setattr.len()),
            1,
            "one wait per inode"
        );
        queues(&fx.path_map, |q| {
            for p in q.setattr.entries.values_mut() {
                p.since -= ENROLL_RETRY_FOR;
                p.next = Instant::now();
            }
        });
        assert!(!retry_pending_enrollments(&fx.path_map, None).waiting);
        assert!(replacement_raws(&fx.path_map).is_empty());
        assert!(fx.rows().is_empty());
        assert_eq!(queues(&fx.path_map, |q| q.setattr.len()), 0);
    }

    /// Lab PR 229: a content change read together with a mode change (a
    /// write and a `chmod u+s`, or a file replaced by a set-uid one) is a
    /// `Modified` row that names the mode change too; it used to drop it.
    #[test]
    fn a_content_change_names_the_mode_change_with_it() {
        use std::os::unix::fs::PermissionsExt;
        let mut fx = SetattrFixture::new();
        std::fs::write(&fx.file, b"ELF backdoor").unwrap();
        std::fs::set_permissions(&fx.file, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let raw = fake_raw(fx.key.dev, fx.key.ino, FimOp::Modified as u8);
        let (emitted, mut out) = fx.check(&raw);
        assert!(emitted);
        let Event::Fim(ev) = out.remove(0) else {
            panic!("expected Event::Fim")
        };
        assert_eq!(ev.op, FimOp::Modified);
        assert_ne!(ev.new_sha256, ev.baseline_sha256);
        let attrs = ev.attrs.expect("the mode change rides on the row");
        assert_eq!((attrs.mode_before, attrs.mode_after), (0o755, 0o4755));
        let rows = fx.rows();
        assert_eq!(rows[0]["op"], FimOp::Modified as u8);
        assert_eq!(rows[0]["attrs"]["mode_after"], 0o4755);
        // the content alone: no attributes on the row
        std::fs::set_permissions(&fx.file, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (emitted, _) = fx.check(&raw);
        assert!(emitted);
        let rows = fx.rows();
        assert_eq!(rows[1]["op"], FimOp::Modified as u8);
        assert!(rows[1].get("attrs").is_none(), "{}", rows[1]);
    }

    fn dummy_baseline(path: &str, sha256: &str) -> BaselineEntry {
        BaselineEntry {
            ts: "2026-05-19T00:00:00.000000Z".to_string(),
            path: path.to_string(),
            sha256: sha256.to_string(),
            mode: "0o644".to_string(),
            uid: 0,
            gid: 0,
            size_bytes: 11,
            is_symlink: false,
            target: None,
            agent_id: "00".repeat(16),
            prev_hash: GENESIS_PREV_HASH.to_string(),
            entry_hash: "deadbeef".repeat(8),
            agent_sig: "A".repeat(88),
        }
    }

    // ── C4 test 1: InodePathMap insert + lookup ─────────────────────

    #[test]
    fn inode_path_map_insert_and_lookup_round_trip() {
        let map = InodePathMap::new();
        assert!(map.is_empty());
        let key = InodeKey {
            dev: 0x800002,
            ino: 42,
        };
        map.insert(key, "/usr/bin/sshd".to_string());
        assert_eq!(map.len(), 1);
        assert_eq!(map.lookup(&key), Some("/usr/bin/sshd".to_string()));
        // Re-insert same key: idempotent, value replaced.
        map.insert(key, "/usr/sbin/sshd".to_string());
        assert_eq!(map.len(), 1);
        assert_eq!(map.lookup(&key), Some("/usr/sbin/sshd".to_string()));
        // Unknown key: None.
        let other = InodeKey {
            dev: 0x800002,
            ino: 99,
        };
        assert_eq!(map.lookup(&other), None);
    }

    // ── C4 test 2: Classifier provisional severity ──────────────────

    // ── C4 test 6: FimDriftEntry serde round-trip with Q4 fields ───

    #[test]
    fn fim_drift_entry_round_trips_with_q4_skipped_field() {
        let entry = FimDriftEntry {
            ts: "2026-05-19T00:00:00.000000Z".to_string(),
            path: "/etc/passwd".to_string(),
            op: FimOp::Modified,
            baseline_sha256: Some("aa".repeat(32)),
            new_sha256: Some("bb".repeat(32)),
            modifier_pid: 12345,
            modifier_uid: 0,
            modifier_comm: "dpkg".to_string(),
            severity: DriftSeverity::Medium,
            decision_engine_skipped: true,
            skip_reason: "rate_limit:tier_medium".to_string(),
            agent_id: "00".repeat(16),
            prev_hash: GENESIS_PREV_HASH.to_string(),
            entry_hash: "deadbeef".repeat(8),
            agent_sig: "A".repeat(88),
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(
            json.contains(r#""decision_engine_skipped":true"#),
            "field must surface in JSON: {json}"
        );
        let restored: FimDriftEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, entry);
    }

    /// BUG-026 migration GATE: an existing on-disk **v1** `fim_drift.jsonl`
    /// line (legacy flat `FimDriftEntry`, NO `fmt_ver`) MUST still verify
    /// under the rotation-aware reader after the payload/envelope split —
    /// breaking files already on disk is the migration's main risk. Proven
    /// two ways: (1) byte-equality of the serialisations; (2) end-to-end
    /// verification of a REALLY-signed v1 line via
    /// `chainlog::verify_log_set::<FimDriftPayload>`.
    #[test]
    fn bug026_legacy_v1_drift_line_still_verifies() {
        use crate::chainlog::{ChainLine, verify_log_set};
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let pk = key.verifying_key();
        let agent_id = [7u8; 16];

        let draft = FimDriftDraft {
            path: "/etc/passwd".to_string(),
            op: FimOp::Modified,
            baseline_sha256: Some("aa".repeat(32)),
            new_sha256: Some("bb".repeat(32)),
            modifier_pid: 4242,
            modifier_uid: 0,
            modifier_comm: "evil".to_string(),
            severity: DriftSeverity::High,
            decision_engine_skipped: false,
            skip_reason: String::new(),
            attrs: None,
        };
        // A real legacy v1 line — built + signed EXACTLY as the old writer did.
        let legacy = build_signed_drift_entry(&draft, &key, &agent_id, GENESIS_PREV_HASH).unwrap();

        // (1) byte-equality: ChainLine<FimDriftPayload>{fmt_ver:None} with the
        // same field values serialises identically to the legacy entry.
        let envelope = ChainLine {
            payload: FimDriftPayload {
                ts: legacy.ts.clone(),
                path: legacy.path.clone(),
                op: legacy.op,
                baseline_sha256: legacy.baseline_sha256.clone(),
                new_sha256: legacy.new_sha256.clone(),
                modifier_pid: legacy.modifier_pid,
                modifier_uid: legacy.modifier_uid,
                modifier_comm: legacy.modifier_comm.clone(),
                severity: legacy.severity,
                decision_engine_skipped: legacy.decision_engine_skipped,
                skip_reason: legacy.skip_reason.clone(),
                agent_id: legacy.agent_id.clone(),
                attrs: None,
            },
            fmt_ver: None,
            prev_hash: legacy.prev_hash.clone(),
            entry_hash: legacy.entry_hash.clone(),
            agent_sig: legacy.agent_sig.clone(),
        };
        assert_eq!(
            serde_json::to_string(&envelope).unwrap(),
            serde_json::to_string(&legacy).unwrap(),
            "ChainLine<FimDriftPayload>{{fmt_ver:None}} must serialise byte-identically \
             to the legacy FimDriftEntry — else on-disk v1 lines stop verifying"
        );

        // (2) end-to-end: the really-signed legacy line verifies via the
        // rotation-aware reader (same hash pre-image ⇒ same digest ⇒ sig OK).
        let log = dir.path().join("fim_drift.jsonl");
        std::fs::write(
            &log,
            format!("{}\n", serde_json::to_string(&legacy).unwrap()),
        )
        .unwrap();
        let report = verify_log_set::<FimDriftPayload>(&log, &pk).unwrap();
        assert_eq!(report.total_records, 1);
    }

    // ── C4 test 7: process_drift skips path-unknown events ──────────

    #[test]
    fn process_drift_skips_when_inode_path_unknown() {
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new(); // empty
        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let mut out: Vec<Event> = Vec::new();
        let raw = fake_raw(0x800002, 99, FimOp::Modified as u8);
        let emitted = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &classifier,
            &rate_limiter,
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(!emitted, "unknown path → no event");
        // Drift log not appended either (no path → can't even
        // make a meaningful row).
        assert!(
            !drift_path.exists() || std::fs::read_to_string(&drift_path).unwrap().is_empty(),
            "unknown-path skip must NOT append to drift log"
        );
    }

    /// The review of #554: a watched log of `n` bytes the drain has read
    /// once (its size noted), its key, and a `process_drift` of `raw` on it
    /// with the drain's own state, the event judged as rsyslogd's (the log's
    /// path, rsyslogd its writer as `uid`) by NN-L-FIM-005.
    struct LogFixture {
        _dir: TempDir,
        log: std::path::PathBuf,
        key: InodeKey,
        path_map: InodePathMap,
        drift_db: FimDriftDb,
        base: BaselineEntry,
    }

    impl LogFixture {
        fn new(n: usize) -> Self {
            use std::os::unix::fs::MetadataExt;
            let dir = TempDir::new().unwrap();
            let sk = fresh_signing_key(&dir);
            let drift_db = FimDriftDb::open(
                &dir.path().join("drift.jsonl"),
                sk,
                [0u8; 16],
                std::sync::Arc::new(crate::chainlog::NoProtection),
                crate::chainlog::RotationConfig::default(),
            )
            .unwrap();
            let log = dir.path().join("auth.log");
            std::fs::write(&log, vec![b'x'; n]).unwrap();
            let m = std::fs::metadata(&log).unwrap();
            let key = InodeKey {
                dev: m.dev(),
                ino: m.ino(),
            };
            let path_map = InodePathMap::new();
            path_map.insert(key, log.to_string_lossy().to_string());
            path_map.note_size(&key, n as u64);
            let base = dummy_baseline(&log.to_string_lossy(), &"99".repeat(32));
            Self {
                _dir: dir,
                log,
                key,
                path_map,
                drift_db,
                base,
            }
        }

        /// Lot 351: the start's baseline of the log is its content now (its
        /// SHA-256, size, mode and owner), as the install's signed one is.
        fn baseline_now(&mut self) {
            use std::os::unix::fs::MetadataExt;
            let bytes = std::fs::read(&self.log).unwrap();
            let m = std::fs::metadata(&self.log).unwrap();
            self.base.sha256 = hex::encode(Sha256::digest(&bytes));
            self.base.size_bytes = bytes.len() as u64;
            self.base.mode = format!("0o{:o}", m.mode() & 0o7777);
            self.base.uid = m.uid();
            self.base.gid = m.gid();
        }

        /// Lot 351: `bytes` appended to the log (rsyslogd's write).
        fn append(&self, bytes: &[u8]) {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&self.log)
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }

        /// Lot 351: the log truncated to `len` bytes.
        fn truncate(&self, len: u64) {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&self.log)
                .unwrap()
                .set_len(len)
                .unwrap();
        }

        /// NN-L-FIM-005's verdict on `fe` as the record of a writer that is
        /// not rsyslogd (`/usr/bin/truncate`, as root).
        fn judged_as_another(fe: &FimEvent) -> Option<nn_model::Verdict> {
            use nn_core::decision::Rule;
            let mut fe = fe.clone();
            fe.path = "/var/log/auth.log".into();
            fe.modifier_exe = Some("/usr/bin/truncate".into());
            fe.modifier_uid = 0;
            nn_core::fim::rules::NnLFim005LogTruncated::new(Some(102)).evaluate(&Event::Fim(fe))
        }

        fn raw(&self, pid: u32, op_flags: u8) -> FimDriftRaw {
            let mut raw = fake_raw(self.key.dev, self.key.ino, FimOp::Modified as u8);
            raw.modifier_pid = pid;
            raw.op_flags = op_flags;
            raw
        }

        /// The record's event, `None` when the drain emitted none.
        fn drift(&mut self, raw: &FimDriftRaw) -> Option<FimEvent> {
            let mut out = Vec::new();
            process_drift(
                raw,
                &self.path_map,
                Some(&self.base),
                &mut self.drift_db,
                &DriftClassifier::new(),
                &DriftRateLimiter::with_caps(100, 100),
                None,
                None,
                Some(&mut out),
            )
            .unwrap();
            match out.pop() {
                Some(Event::Fim(fe)) => Some(fe),
                None => None,
                other => panic!("{other:?}"),
            }
        }

        /// NN-L-FIM-005's verdict on `fe` as rsyslogd's record (`uid`).
        fn judged_as_rsyslogd(fe: &FimEvent, uid: u32) -> Option<nn_model::Verdict> {
            use nn_core::decision::Rule;
            let mut fe = fe.clone();
            fe.path = "/var/log/auth.log".into();
            fe.modifier_exe = Some("/usr/sbin/rsyslogd".into());
            fe.modifier_uid = uid;
            nn_core::fim::rules::NnLFim005LogTruncated::new(Some(102)).evaluate(&Event::Fim(fe))
        }
    }

    /// The review of #554 (named, F1): `fallocate(FALLOC_FL_COLLAPSE_RANGE)`
    /// on a log opened `O_WRONLY|O_APPEND` removes its first blocks through
    /// the write check (the kernel's record: `O_APPEND` writes by one
    /// writer), with no setattr. Read smaller, with no other process's
    /// truncation seen, the record is NOT rsyslogd's append: NN-L-FIM-005
    /// fires, High — root's rsyslogd (Debian) and the syslog user's alike,
    /// as on `main`. (On #554's head the kernel's append bits alone exempted
    /// it: a root log wipe behind rsyslogd's image.)
    #[test]
    fn a_log_collapsed_through_an_o_append_fd_is_not_rsyslogd_s_append() {
        let mut fx = LogFixture::new(8_292);
        // the kernel's operation where the file system has it (ext4, xfs),
        // else the size it leaves: the drain reads only the file
        let collapsed = {
            use std::os::unix::io::AsRawFd;
            let f = std::fs::OpenOptions::new()
                .append(true)
                .open(&fx.log)
                .unwrap();
            // SAFETY: a valid fd; FALLOC_FL_COLLAPSE_RANGE of the first block.
            unsafe { libc::fallocate(f.as_raw_fd(), libc::FALLOC_FL_COLLAPSE_RANGE, 0, 4096) == 0 }
        };
        if !collapsed {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&fx.log)
                .unwrap()
                .set_len(4_196)
                .unwrap();
        }
        let raw = fx.raw(4_100, FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER);
        let fe = fx.drift(&raw).expect("the shrink is a drift");
        assert_eq!(fe.new_size, Some(4_196));
        for uid in [0, 102] {
            let v = LogFixture::judged_as_rsyslogd(&fe, uid)
                .expect("a collapsed log is no rsyslogd append");
            assert_eq!(v.severity, nn_model::Severity::High);
        }
    }

    /// The review of #554 (named, F1): `logrotate`'s `copytruncate`
    /// truncates the log rsyslogd appends to (a size setattr: its own record,
    /// `FIM_SETATTR_SIZE`, logrotate's), and rsyslogd's pending appends leave
    /// at logrotate's close with the kernel's word that ANOTHER process
    /// truncated the file meanwhile — read smaller, they stay exempt from
    /// NN-L-FIM-005. The kernel's word without the truncation's record read
    /// first, a truncation by the writer's own pid, a record in between that
    /// took it, or the record read without the kernel's word: judged as a
    /// shrink (High).
    #[test]
    fn copytruncate_s_truncation_still_explains_rsyslogd_s_appends() {
        const BOTH: u8 = FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER;
        let (logrotate, rsyslogd) = (4_200, 600);
        let mut fx = LogFixture::new(81_920);
        std::fs::write(&fx.log, b"a line after the rotation\n").unwrap();
        // logrotate's truncation, read first: judged on its own
        let setattr = fx.raw(logrotate, FIM_SETATTR_SIZE);
        let own = fx.drift(&setattr).expect("the truncation's own record");
        assert!(!own.truncated_by_another && !own.appends_only);
        let at_close = fx.raw(rsyslogd, BOTH | FIM_WRITE_TRUNCATED_BY_ANOTHER);
        // the drain read the size after the truncation; the appends' record
        // is measured against the size before it
        fx.path_map.note_size(&fx.key, 81_920);
        let fe = fx.drift(&at_close).expect("rsyslogd's appends");
        assert!(fe.truncated_by_another);
        for uid in [0, 102] {
            assert!(LogFixture::judged_as_rsyslogd(&fe, uid).is_none());
        }
        // the truncation's record answers once
        fx.path_map.note_size(&fx.key, 81_920);
        let again = fx.drift(&at_close).unwrap();
        assert!(!again.truncated_by_another);
        assert!(LogFixture::judged_as_rsyslogd(&again, 0).is_some());
        // the writer's own truncation
        fx.drift(&fx.raw(rsyslogd, FIM_SETATTR_SIZE));
        fx.path_map.note_size(&fx.key, 81_920);
        assert!(!fx.drift(&at_close).unwrap().truncated_by_another);
        // a record in between took it (a chmod's: no size)
        fx.drift(&fx.raw(logrotate, FIM_SETATTR_SIZE));
        fx.drift(&fx.raw(logrotate, 0));
        fx.path_map.note_size(&fx.key, 81_920);
        assert!(!fx.drift(&at_close).unwrap().truncated_by_another);
        // read, but the kernel did not see it while the writes were pending
        fx.drift(&fx.raw(logrotate, FIM_SETATTR_SIZE));
        fx.path_map.note_size(&fx.key, 81_920);
        let unseen = fx.drift(&fx.raw(rsyslogd, BOTH)).unwrap();
        assert!(!unseen.truncated_by_another);
        assert!(LogFixture::judged_as_rsyslogd(&unseen, 0).is_some());
    }

    /// Lot 350 (named, F2-1: NN-L-FIM-005 High on `/var/log/syslog` at 4 of
    /// 10 fresh installs on Ubuntu). A record leaves the kernel at the close
    /// of ANY file of the inode: rsyslogd never closes its log, so its
    /// pending appends leave at the close of the start's baseline read — or
    /// of the drain's own re-hash of the previous record. An append landing
    /// before that re-hash is measured by it, and its record, emitted by the
    /// re-hash's close, reads the very same bytes: "no growth", High on
    /// `main`. It is rsyslogd's append (the kernel's record: `O_APPEND`
    /// writes by rsyslogd alone, all already read): exempt. The same bytes
    /// without the kernel's record of appends by one writer, a writer that is
    /// not rsyslogd, a shrink, or the same size with other bytes (an
    /// in-place rewrite): High, as on `main`.
    #[test]
    fn rsyslogd_s_appends_the_drain_already_read_are_not_a_truncation() {
        use nn_core::decision::Rule;
        use std::io::{Seek, Write};
        const BOTH: u8 = FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER;
        let rsyslogd = 600;
        let mut fx = LogFixture::new(4_000);
        let append = |fx: &LogFixture, line: &[u8]| {
            std::fs::OpenOptions::new()
                .append(true)
                .open(&fx.log)
                .unwrap()
                .write_all(line)
                .unwrap()
        };
        // two appends, then the start's baseline read closes the log: the
        // first record; the drain's read of it measures both
        append(&fx, b"systemd[1]: Started northnarrow-agent.service\n");
        append(&fx, b"systemd[1]: Reloading finished in 227 ms.\n");
        let first = fx.drift(&fx.raw(rsyslogd, BOTH)).expect("a drift");
        assert!(
            LogFixture::judged_as_rsyslogd(&first, 102).is_none(),
            "an append"
        );
        // the second append's record, emitted by that read's own close
        let again = fx.drift(&fx.raw(rsyslogd, BOTH)).expect("a drift");
        assert_eq!(
            again.new_size, again.baseline_size,
            "no growth since the read"
        );
        for uid in [0, 102] {
            assert!(
                LogFixture::judged_as_rsyslogd(&again, uid).is_none(),
                "appends already read are rsyslogd's appends"
            );
        }
        // the review of #690 (F4a): one writer, O_APPEND or not
        for (flags, one) in [
            (0, false),
            (FIM_WRITE_APPEND_ONLY, false),
            (FIM_WRITE_ONE_WRITER, true),
            (BOTH, true),
        ] {
            let fe = fx.drift(&fx.raw(rsyslogd, flags)).expect("a drift");
            assert_eq!(fe.one_writer, one, "{flags:#x}");
        }
        assert!(!super::one_writer(&fx.raw(rsyslogd, BOTH), FimOp::Created));
        // the same bytes, without the kernel's record of appends by one writer
        for flags in [0, FIM_WRITE_APPEND_ONLY, FIM_WRITE_ONE_WRITER] {
            let fe = fx.drift(&fx.raw(rsyslogd, flags)).expect("a drift");
            for uid in [0, 102] {
                let v = LogFixture::judged_as_rsyslogd(&fe, uid).expect("not known as appends");
                assert_eq!(v.severity, nn_model::Severity::High);
            }
        }
        // the same bytes, a writer that is not the rsyslog daemon
        let fe = fx.drift(&fx.raw(4_300, BOTH)).expect("a drift");
        let mut other = fe.clone();
        other.path = "/var/log/auth.log".into();
        other.modifier_exe = Some("/usr/bin/python3.12".into());
        let v = nn_core::fim::rules::NnLFim005LogTruncated::new(Some(102))
            .evaluate(&Event::Fim(other))
            .expect("not rsyslogd");
        assert_eq!(v.severity, nn_model::Severity::High);
        // the same size, other bytes (rewritten in place): not the bytes read
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&fx.log)
            .unwrap();
        f.seek(std::io::SeekFrom::Start(0)).unwrap();
        f.write_all(b"yyyy").unwrap();
        drop(f);
        let fe = fx.drift(&fx.raw(rsyslogd, BOTH)).expect("a drift");
        assert_eq!(fe.new_size, fe.baseline_size);
        for uid in [0, 102] {
            let v = LogFixture::judged_as_rsyslogd(&fe, uid).expect("rewritten in place");
            assert_eq!(v.severity, nn_model::Severity::High);
        }
        // a shrink: High
        std::fs::OpenOptions::new()
            .write(true)
            .open(&fx.log)
            .unwrap()
            .set_len(1_000)
            .unwrap();
        let fe = fx.drift(&fx.raw(rsyslogd, BOTH)).expect("a drift");
        for uid in [0, 102] {
            let v = LogFixture::judged_as_rsyslogd(&fe, uid).expect("a shrink");
            assert_eq!(v.severity, nn_model::Severity::High);
        }
    }

    /// Lot 350 (F2-1): the size noted when a file is watched compares no
    /// content — only a read of its content does, and a new file at the
    /// inode's entry forgets it.
    #[test]
    fn only_a_read_of_the_content_is_compared() {
        let map = InodePathMap::new();
        let k = InodeKey { dev: 1, ino: 2 };
        map.insert(k, "/var/log/syslog".into());
        map.note_size(&k, 10);
        assert!(!map.read_unchanged(&k, 10, "aa"), "a size alone");
        map.note_read(&k, 10, "aa");
        assert!(map.read_unchanged(&k, 10, "aa"));
        assert!(!map.read_unchanged(&k, 10, "ab"), "other bytes");
        assert!(!map.read_unchanged(&k, 11, "aa"), "another size");
        map.remove(&k);
        map.insert(k, "/var/log/syslog".into());
        assert!(
            !map.read_unchanged(&k, 10, "aa"),
            "forgotten with its entry"
        );
        let unwatched = InodeKey { dev: 1, ino: 3 };
        map.note_read(&unwatched, 10, "aa");
        assert!(
            !map.read_unchanged(&unwatched, 10, "aa"),
            "kept for a watched inode only"
        );
    }

    /// Lot 351 (named, the review of #559, F1): a log truncated back to the
    /// exact content of its signed baseline (`truncate -s <baseline size>
    /// /var/log/auth.log` by root, after rsyslogd appended a login's lines)
    /// matched the baseline's SHA-256, mode and owner, and the drain dropped
    /// the record as a no-op: no event, NN-L-FIM-005 never ran, the lines
    /// were erased without a trace. Read smaller than the drain last read
    /// it, it is a shrink, judged with that size (High).
    #[test]
    fn a_log_truncated_back_to_its_baseline_content_is_judged() {
        const BOTH: u8 = FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER;
        let mut fx = LogFixture::new(4_000);
        fx.baseline_now();
        let login = b"sshd[901]: Accepted password for mallory from 203.0.113.7\n";
        fx.append(login);
        let appended = fx.drift(&fx.raw(600, BOTH)).expect("rsyslogd's append");
        assert!(LogFixture::judged_as_rsyslogd(&appended, 102).is_none());
        fx.truncate(4_000);
        let fe = fx
            .drift(&fx.raw(4_300, FIM_SETATTR_SIZE))
            .expect("the truncation reached the rules");
        assert_eq!(fe.new_size, Some(4_000));
        assert_eq!(fe.baseline_size, Some(4_000 + login.len() as u64));
        assert_eq!(fe.new_sha256.map(hex::encode), Some(fx.base.sha256.clone()));
        let v = LogFixture::judged_as_another(&fe).expect("NN-L-FIM-005");
        assert_eq!(v.severity, nn_model::Severity::High);
        // its drift row too: the evidence of the truncation
        let rows = std::fs::read_to_string(fx._dir.path().join("drift.jsonl")).unwrap();
        assert_eq!(
            rows.lines().count(),
            2,
            "the append's row and the truncation's"
        );
        // and a log the agent watched larger than its baseline (a restart
        // after the log grew: the size noted at the watch, no read)
        let mut fx = LogFixture::new(4_000);
        fx.baseline_now();
        fx.append(login);
        fx.path_map.note_size(&fx.key, 4_000 + login.len() as u64);
        fx.truncate(4_000);
        let fe = fx.drift(&fx.raw(4_300, FIM_SETATTR_SIZE)).expect("judged");
        assert!(LogFixture::judged_as_another(&fe).is_some());
    }

    /// Lot 351 (the review of #559, F1): what is no shrink of what the drain
    /// read stays the no-op it was — a size setattr that changed nothing
    /// (`truncate -s` to the size the log has, the baseline's), a touch, and
    /// a record read as the baseline the drain had read as such — and
    /// `logrotate`'s `copytruncate` of a log whose baseline is empty is
    /// judged on logrotate's own record only (as for any other baseline:
    /// the packaged rotation is recorded Low, `LogRotation`), rsyslogd's
    /// pending appends at its close staying exempt.
    #[test]
    fn what_shrank_nothing_since_the_drain_s_read_stays_a_no_op() {
        const BOTH: u8 = FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER;
        let mut fx = LogFixture::new(4_000);
        fx.baseline_now();
        assert!(fx.drift(&fx.raw(4_300, FIM_SETATTR_SIZE)).is_none());
        assert!(fx.drift(&fx.raw(4_300, 0)).is_none());
        fx.truncate(4_000);
        assert!(fx.drift(&fx.raw(4_300, FIM_SETATTR_SIZE)).is_none());
        assert!(fx.drift(&fx.raw(600, BOTH)).is_none());
        // copytruncate, the baseline empty (a log rotated at the install)
        let (logrotate, rsyslogd) = (4_200, 600);
        let mut fx = LogFixture::new(0);
        fx.baseline_now();
        fx.append(b"a line rsyslogd wrote\n");
        fx.drift(&fx.raw(rsyslogd, BOTH))
            .expect("rsyslogd's append");
        fx.truncate(0);
        let own = fx
            .drift(&fx.raw(logrotate, FIM_SETATTR_SIZE))
            .expect("logrotate's truncation, on its own record");
        assert_eq!((own.new_size, own.modifier_pid), (Some(0), logrotate));
        let at_close = fx.raw(rsyslogd, BOTH | FIM_WRITE_TRUNCATED_BY_ANOTHER);
        assert!(fx.drift(&at_close).is_none(), "nothing left to judge");
        fx.append(b"the next line\n");
        let next = fx.drift(&at_close).expect("rsyslogd's next append");
        assert!(LogFixture::judged_as_rsyslogd(&next, 102).is_none());
    }

    /// The review of #554 (named, N2; lot 348): a size setattr by another
    /// process that shrank nothing — a same-size `ftruncate`, an extension —
    /// explains no later collapse of the log: rsyslogd's record with the
    /// kernel's word "truncated by another" after it is judged as a shrink
    /// (High). A setattr the drain could not size notes nothing either. A
    /// real truncation still explains it (the copytruncate test).
    #[test]
    fn a_size_setattr_that_shrank_nothing_explains_no_shrink() {
        const BOTH: u8 = FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER;
        let (other, rsyslogd) = (4_300, 600);
        let at_close = |fx: &LogFixture| fx.raw(rsyslogd, BOTH | FIM_WRITE_TRUNCATED_BY_ANOTHER);
        for (what, len) in [("same size", 81_920u64), ("extended", 90_000)] {
            let mut fx = LogFixture::new(81_920);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&fx.log)
                .unwrap()
                .set_len(len)
                .unwrap();
            let own = fx
                .drift(&fx.raw(other, FIM_SETATTR_SIZE))
                .unwrap_or_else(|| panic!("{what}: the setattr's own record"));
            assert!(!own.truncated_by_another, "{what}");
            // then the log collapses under rsyslogd's pending appends
            std::fs::write(&fx.log, b"one line\n").unwrap();
            let raw = at_close(&fx);
            let fe = fx.drift(&raw).expect("the collapse is a drift");
            assert!(!fe.truncated_by_another, "{what}: noted");
            for uid in [0, 102] {
                assert!(
                    LogFixture::judged_as_rsyslogd(&fe, uid).is_some(),
                    "{what}: exempt"
                );
            }
        }
        // a truncation the drain could not size (the file gone): nothing
        // noted; a later record finds none
        let mut fx = LogFixture::new(81_920);
        std::fs::remove_file(&fx.log).unwrap();
        let _ = fx.drift(&fx.raw(other, FIM_SETATTR_SIZE));
        assert_eq!(fx.path_map.take_truncation(&fx.key), None);
        // CONTROL: a real shrink is noted, by its writer
        let mut fx = LogFixture::new(81_920);
        std::fs::write(&fx.log, b"after\n").unwrap();
        fx.drift(&fx.raw(other, FIM_SETATTR_SIZE));
        assert_eq!(fx.path_map.take_truncation(&fx.key), Some(other));
    }

    /// Lot 376: logrotate's `create` on the log of [`LogFixture`] — the log
    /// renamed away by `renamer`, a new one written with `new` in its place
    /// — and the drain's record of that rename. The new file's key.
    fn rotate_by_create(fx: &mut LogFixture, renamer: u32, new: &[u8]) -> InodeKey {
        std::fs::rename(&fx.log, fx.log.with_extension("log.1")).unwrap();
        std::fs::write(&fx.log, new).unwrap();
        let mut renamed = fake_raw(fx.key.dev, fx.key.ino, FimOp::Renamed as u8);
        renamed.modifier_pid = renamer;
        renamed.modifier_comm = *b"logrotate\0\0\0\0\0\0\0";
        let fe = fx.drift(&renamed).expect("the rename's own event");
        assert_eq!(fe.op, FimOp::Renamed);
        key_for_path(&fx.log).unwrap()
    }

    /// Lot 376 (mini-hunt): the check of the file found at a path after its
    /// watched inode was renamed away is the renamer's, for a path watched
    /// in its own right — an editor's backup rename (`sshd_config` to
    /// `sshd_config~`, a new file written) is checked as its change, as a
    /// rename over it is (FIMR-004). Not for a runtime child of a watched
    /// directory: the directory's own event enrolls and judges the file put
    /// back (no second check). Nothing at the path: no check (a return is
    /// awaited).
    #[test]
    fn the_file_found_at_a_renamed_away_path_is_checked_as_the_renamer_s() {
        let dir = TempDir::new().unwrap();
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            fresh_signing_key(&dir),
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();
        let renamed_away =
            |name: &str, class: WatchClass, back: bool, drift_db: &mut FimDriftDb| {
                let watched = dir.path().join(name);
                std::fs::write(&watched, b"PermitRootLogin no\n").unwrap();
                let key = key_for_path(&watched).unwrap();
                let _ = path_map.insert_as(key, watched.to_string_lossy().to_string(), class);
                std::fs::rename(&watched, dir.path().join(format!("{name}~"))).unwrap();
                if back {
                    std::fs::write(&watched, b"PermitRootLogin yes\n").unwrap();
                }
                let mut raw = fake_raw(key.dev, key.ino, FimOp::Renamed as u8);
                raw.modifier_pid = 7_000;
                let _ = process_drift(
                    &raw,
                    &path_map,
                    None,
                    drift_db,
                    &DriftClassifier::new(),
                    &DriftRateLimiter::new(),
                    None,
                    None,
                    None,
                );
                // a file put at an empty path after the settle is a return
                // awaited (its own check), not the renamer's
                if !back {
                    std::fs::write(&watched, b"later\n").unwrap();
                }
                replacement_raws(&path_map)
                    .into_iter()
                    .filter(|r| r.modifier_pid == 7_000)
                    .count()
            };
        assert_eq!(
            renamed_away("sshd_config", WatchClass::Configured, true, &mut drift_db),
            1,
            "the editor's new file: its change"
        );
        assert_eq!(
            renamed_away("x.conf", WatchClass::RuntimeChild, true, &mut drift_db),
            0,
            "a runtime child: its directory's event"
        );
        assert_eq!(
            renamed_away("sudoers", WatchClass::Configured, false, &mut drift_db),
            0,
            "nothing at the path"
        );
    }

    /// Lot 376 (named, the rc9 soak: NN-L-FIM-005 High by rsyslogd at a cold
    /// boot's shutdown — 2604 ×3, 2404 ×1). logrotate's `create` renames the
    /// log away and puts a new file at its path; the drain watched the new
    /// file with no check and no size, so its FIRST record — rsyslogd's
    /// next close, its last flush at the shutdown hours later — was measured
    /// against the old file's baseline: a "shrink" by rsyslogd, High. The
    /// rotation's shrink, judged late and on the wrong writer.
    ///
    /// Now the new file's size is read as it is watched: rsyslogd's appends
    /// to it (its shutdown flush) grew it — exempt by the daemon's identity,
    /// whichever comes first; and the rotation itself is checked once, as
    /// the renamer's modification of the path (logrotate by hand: High,
    /// EXPECTED; under its timer: Low, [`nn_core::fim::rules::LogRotation`]).
    /// The attack shapes stay High: a writer that is not rsyslogd shrinking
    /// the new file, and a log moved away with a new file put in its place
    /// by any other program.
    #[test]
    fn a_rotated_log_is_judged_on_its_renamer_and_its_new_file_from_its_own_size() {
        const BOTH: u8 = FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER;
        let (logrotate, rsyslogd) = (4_200, 600);
        let flush = |key: InodeKey| {
            let mut raw = fake_raw(key.dev, key.ino, FimOp::Modified as u8);
            raw.modifier_pid = rsyslogd;
            raw.op_flags = BOTH;
            raw
        };
        let judged_as = |fe: &FimEvent, exe: &str| {
            use nn_core::decision::Rule;
            let mut fe = fe.clone();
            fe.path = "/var/log/auth.log".into();
            fe.modifier_exe = Some(exe.into());
            fe.modifier_uid = 0;
            nn_core::fim::rules::NnLFim005LogTruncated::new(Some(102)).evaluate(&Event::Fim(fe))
        };
        // rsyslogd's flush read before the rotation's check, and after it
        for check_first in [false, true] {
            let mut fx = LogFixture::new(4_000);
            fx.baseline_now();
            let new = rotate_by_create(&mut fx, logrotate, b"");
            let mut checks: Vec<_> = replacement_raws(&fx.path_map)
                .into_iter()
                .filter(|r| r.modifier_pid == logrotate)
                .collect();
            assert_eq!(checks.len(), 1, "one check of the file put at the path");
            assert_eq!(
                (checks[0].target_dev, checks[0].target_ino),
                (new.dev, new.ino)
            );
            assert_eq!(checks[0].op, FimOp::Modified as u8);
            let check = checks.remove(0);
            let judge_check = |fx: &mut LogFixture| {
                let fe = fx.drift(&check).expect("the path's file changed");
                assert_eq!((fe.op, fe.modifier_pid), (FimOp::Modified, logrotate));
                let v = judged_as(&fe, "/usr/sbin/logrotate").expect("the rotation is judged");
                assert_eq!(v.severity, nn_model::Severity::High);
            };
            if check_first {
                judge_check(&mut fx);
            }
            fx.append(b"rsyslogd: exiting on signal 15\n");
            let fe = fx
                .drift(&flush(new))
                .expect("rsyslogd's appends are a drift");
            assert_eq!(fe.baseline_size, Some(0), "measured against the new file");
            for uid in [0, 102] {
                assert!(
                    LogFixture::judged_as_rsyslogd(&fe, uid).is_none(),
                    "rsyslogd's last flush to the rotated log is its append (check first: {check_first})"
                );
            }
            if !check_first {
                judge_check(&mut fx);
            }
            // the attack shape: another writer shrinks the new log — High
            fx.truncate(3);
            let mut cut = fake_raw(new.dev, new.ino, FimOp::Modified as u8);
            cut.modifier_pid = 4_300;
            cut.op_flags = FIM_SETATTR_SIZE;
            let fe = fx.drift(&cut).expect("a truncation");
            let v = LogFixture::judged_as_another(&fe).expect("a truncation by another writer");
            assert_eq!(v.severity, nn_model::Severity::High);
        }
        // the attack shape: a log moved away by a program run from /tmp, a
        // forged one put in its place — judged as that program's change of
        // the log, High
        let mut fx = LogFixture::new(4_000);
        fx.baseline_now();
        let mover = 4_400;
        let new = rotate_by_create(&mut fx, mover, b"Nov 20 nothing to see\n");
        let check = replacement_raws(&fx.path_map)
            .into_iter()
            .find(|r| r.modifier_pid == mover)
            .expect("the forged file is checked");
        assert_eq!((check.target_dev, check.target_ino), (new.dev, new.ino));
        let fe = fx.drift(&check).expect("a drift");
        let v = judged_as(&fe, "/tmp/.x/mv").expect("High");
        assert_eq!(v.severity, nn_model::Severity::High);
    }

    /// The review of #583 (named, F1): the drain's check of a file put at a
    /// path whose watched file was renamed AWAY (logrotate's `create`: the
    /// old content kept as `wtmp.1`) carries the mark `renamed_away` — what
    /// NN-L-FIM-019's rotation arm needs to tell a hand rotation from a
    /// truncation ([`nn_core::fim::rules::LogRotation`]). Nothing else
    /// carries it: a rename OVER the watched file (FIMR-004: its content
    /// gone), a truncation in place, a write, and a kernel record that came
    /// with the bit set (the drain's alone: cleared at the decode).
    #[test]
    fn a_rename_away_check_carries_its_mark_and_nothing_else_does() {
        let logrotate = 4_200;
        let mut fx = LogFixture::new(4_000);
        fx.baseline_now();
        let new = rotate_by_create(&mut fx, logrotate, b"");
        let check = replacement_raws(&fx.path_map)
            .into_iter()
            .find(|r| r.modifier_pid == logrotate)
            .expect("the rotation's check");
        assert_eq!(check.op_flags, FIM_RENAMED_AWAY, "the mark alone");
        let fe = fx.drift(&check).expect("the path's file changed");
        assert!(fe.renamed_away, "a rename away");
        assert_eq!((fe.op, fe.modifier_pid), (FimOp::Modified, logrotate));
        // a truncation in place of the new file, by another writer: no mark
        fx.append(b"a line\n");
        fx.truncate(0);
        let mut cut = fake_raw(new.dev, new.ino, FimOp::Modified as u8);
        cut.modifier_pid = 4_300;
        cut.op_flags = FIM_SETATTR_SIZE;
        let fe = fx.drift(&cut).expect("a truncation");
        assert!(!fe.renamed_away, "a truncation in place");
        // a rename OVER the watched file (FIMR-004): no mark
        let mut fx = LogFixture::new(4_000);
        fx.baseline_now();
        let prepared = fx.log.with_extension("new");
        std::fs::write(&prepared, b"").unwrap();
        std::fs::rename(&prepared, &fx.log).unwrap();
        let mut over = fake_raw(fx.key.dev, fx.key.ino, FimOp::Renamed as u8);
        over.op_flags = FIM_RENAME_REPLACED;
        over.modifier_pid = 4_400;
        let _ = fx.drift(&over);
        let check = replacement_raws(&fx.path_map)
            .into_iter()
            .find(|r| r.modifier_pid == 4_400)
            .expect("the rename over is checked");
        assert_eq!(check.op_flags, 0, "no mark on a rename over");
        let fe = fx.drift(&check).expect("the replaced content");
        assert!(!fe.renamed_away, "a rename over");
        // a kernel record with the drain's bit: cleared at the decode
        let mut forged = fake_raw(fx.key.dev, fx.key.ino, FimOp::Modified as u8);
        forged.op_flags = FIM_RENAMED_AWAY | FIM_WRITE_APPEND_ONLY;
        let mut mounts = crate::sensors::open_sensor::MountTable::default();
        let (decoded, _) = decode_record(bytemuck::bytes_of(&forged), &mut mounts).unwrap();
        assert_eq!(
            decoded.op_flags, FIM_WRITE_APPEND_ONLY,
            "the kernel's bits only"
        );
    }

    /// The review of #554 (named, F1): a record seen at close carries its
    /// writer's start, and its pid may name another process by then — an
    /// `rsyslogd` started at the pid lent its image to a log's shrink. The
    /// writer's executable is read from `/proc` only while it shows that
    /// start, else from the lineage's records of that process: a later
    /// holder of the pid (its `/proc`, its exec record) lends nothing,
    /// unless it started within the start's 2-tick tolerance (re-check of
    /// #554, N1: a residual).
    #[test]
    fn a_writer_s_pid_held_by_another_process_lends_it_no_image() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let start = crate::response::proc_ref::proc_start_ns(pid).expect("its start");
        let mut raw = fake_raw(1, 2, FimOp::Modified as u8);
        raw.modifier_pid = pid;
        // the process that wrote: its /proc
        raw.modifier_start = start;
        assert_eq!(writer_exe_of(&raw, None).as_deref(), Some(exe.as_str()));
        // another process than the one at the pid now (another start)
        raw.modifier_start = start + 60_000_000_000;
        assert_eq!(writer_exe_of(&raw, None), None);
        let dir = TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(dir.path().join("no-proc"));
        // the pid's holder now, its exec recorded: not the writer
        lineage.ingest_exec(pid, 1, "/usr/sbin/rsyslogd", &[], start, start, 0);
        raw.timestamp_ns = start + 120_000_000_000;
        assert_eq!(writer_exe_of(&raw, Some(&lineage)), None);
        // the writer's own exec, recorded at its start: its image
        let own = AuthSessionTracker::new(dir.path().join("no-proc"));
        own.ingest_exec(
            pid,
            1,
            "/usr/bin/dd",
            &[],
            raw.modifier_start,
            raw.modifier_start,
            0,
        );
        assert_eq!(
            writer_exe_of(&raw, Some(&own)).as_deref(),
            Some("/usr/bin/dd")
        );
        // a writer gone that executed nothing since its fork: its forker's
        // exec, through the kernel's fork record at the writer's start
        let forks = AuthSessionTracker::new(dir.path().join("no-proc"));
        let t = start + 120_000_000_000;
        forks.ingest_spawn(4_000_005, 1, "/usr/bin/rsync", t - 3_000);
        let mut gone = fake_raw(1, 2, FimOp::Modified as u8);
        gone.timestamp_ns = t;
        gone.modifier_pid = 4_000_007;
        gone.fork_ppid = 4_000_005;
        gone.fork_start = t - 1_000;
        gone.modifier_start = t - 1_000;
        teach_fork(&gone, Some(&forks));
        assert_eq!(
            writer_exe_of(&gone, Some(&forks)).as_deref(),
            Some("/usr/bin/rsync")
        );
        // the fork record of another process at that pid: not the writer's
        gone.modifier_start = t - 500;
        assert_eq!(writer_exe_of(&gone, Some(&forks)), None);
        // a record without a start (left at the writer's own call): /proc
        raw.modifier_start = 0;
        assert_eq!(writer_exe_of(&raw, None).as_deref(), Some(exe.as_str()));
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Named test (lot 340, the alpha's daily false positives): after
    /// logrotate renamed a log away and created it again, every append
    /// rsyslogd made to the new file was a "truncation" — its size was
    /// compared with the start's baseline of the path (the rotated file's,
    /// larger) — NN-L-FIM-005 High until the file outgrew it (the lab's
    /// `rs:main Q:Reg` records on syslog and auth.log). A drift is measured
    /// against the size the drain last read in that same file: rsyslogd's
    /// append grows it (its carve-out holds), and a truncation in place
    /// still shrinks it (High).
    #[test]
    fn a_rotated_log_s_appends_are_measured_against_the_file_last_read() {
        use nn_core::decision::Rule;
        use nn_core::fim::rules::NnLFim005LogTruncated;
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();
        let log = dir.path().join("syslog");
        // the start's baseline: the file the rotation renamed away
        let mut base = dummy_baseline(&log.to_string_lossy(), &"99".repeat(32));
        base.size_bytes = 4096;
        // the new file at the path, read when it is watched (a creation)
        std::fs::write(&log, b"rotated.\n").unwrap();
        let m = std::fs::metadata(&log).unwrap();
        let k = InodeKey {
            dev: m.dev(),
            ino: m.ino(),
        };
        path_map.insert(k, log.to_string_lossy().to_string());
        let mut drift = |op: FimOp| -> FimEvent {
            let mut out = Vec::new();
            let raw = fake_raw(k.dev, k.ino, op as u8);
            process_drift(
                &raw,
                &path_map,
                Some(&base),
                &mut drift_db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                None,
                None,
                Some(&mut out),
            )
            .unwrap();
            match out.pop() {
                Some(Event::Fim(fe)) => fe,
                other => panic!("{other:?}"),
            }
        };
        let created = drift(FimOp::Created);
        assert_eq!(created.new_size, Some(9));
        let rule = NnLFim005LogTruncated::new(Some(102));
        // the rule's view: the log's path, rsyslogd (the syslog user) the writer
        let as_rsyslogd = |mut fe: FimEvent| {
            fe.path = "/var/log/syslog".into();
            fe.modifier_exe = Some("/usr/sbin/rsyslogd".into());
            fe.modifier_uid = 102;
            Event::Fim(fe)
        };
        // rsyslogd's append: measured against the 9 bytes read, not 4096
        std::fs::OpenOptions::new()
            .append(true)
            .open(&log)
            .unwrap()
            .write_all(b"a line rsyslogd wrote\n")
            .unwrap();
        let fe = drift(FimOp::Modified);
        assert_eq!((fe.baseline_size, fe.new_size), (Some(9), Some(31)));
        assert!(
            rule.evaluate(&as_rsyslogd(fe.clone())).is_none(),
            "an append"
        );
        // as on `main`: against the start's baseline, the same append fired
        let stale = FimEvent {
            baseline_size: Some(4096),
            ..fe
        };
        assert!(rule.evaluate(&as_rsyslogd(stale)).is_some());
        // a truncation in place: a shrink, still High
        std::fs::write(&log, b"x\n").unwrap();
        let fe = drift(FimOp::Modified);
        assert_eq!((fe.baseline_size, fe.new_size), (Some(31), Some(2)));
        let v = rule.evaluate(&as_rsyslogd(fe)).expect("a truncation");
        assert_eq!(v.severity, nn_model::Severity::High);
        // a file removed from the map forgets its size
        path_map.remove(&k);
        assert_eq!(path_map.last_size(&k), None);
    }

    /// Lot 340 (named): the first write after the start, before the
    /// path's baseline reached the drain's cache (the lab: rsyslogd's first
    /// append to auth.log and syslog at every start, NN-L-FIM-005 High with
    /// no baseline), is measured against the size the file had when it was
    /// watched (`note_size` at the watch's population).
    #[test]
    fn the_first_write_after_the_start_is_measured_against_the_size_watched() {
        use std::os::unix::fs::MetadataExt;
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();
        let log = dir.path().join("auth.log");
        std::fs::write(&log, b"0123456789").unwrap();
        let m = std::fs::metadata(&log).unwrap();
        let k = InodeKey {
            dev: m.dev(),
            ino: m.ino(),
        };
        path_map.insert(k, log.to_string_lossy().to_string());
        path_map.note_size(&k, 10);
        std::fs::write(&log, b"0123456789 and a line\n").unwrap();
        let mut out = Vec::new();
        process_drift(
            &fake_raw(k.dev, k.ino, FimOp::Modified as u8),
            &path_map,
            None,
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        let Some(Event::Fim(fe)) = out.pop() else {
            panic!("an event")
        };
        assert_eq!((fe.baseline_size, fe.new_size), (Some(10), Some(22)));
        // a key no longer watched keeps no size
        let other = InodeKey {
            dev: k.dev,
            ino: k.ino + 1,
        };
        path_map.note_size(&other, 5);
        assert_eq!(path_map.last_size(&other), None);
    }

    /// Named test (the review of #552, F6): the size read at a child's
    /// creation in a watched directory (BUG-022's reconstruction) is noted
    /// under the child's own inode, not the directory's — so the child's
    /// first write (rsyslogd's append to a log it recreated) is measured
    /// against it, not against the start's baseline of the path (a
    /// "truncation", NN-L-FIM-005 High).
    #[test]
    fn a_created_child_s_size_is_noted_under_its_own_inode() {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let logs = dir.path().join("log");
        std::fs::create_dir(&logs).unwrap();
        let dir_key = InodeKey {
            dev: 0x1234,
            ino: 99,
        };
        let path_map = InodePathMap::new();
        path_map.insert(dir_key, logs.to_string_lossy().into_owned());
        let child = logs.join("syslog");
        std::fs::write(&child, b"recreated\n").unwrap();
        // the start's baseline of the path: the file rotated away
        let mut base = dummy_baseline(&child.to_string_lossy(), &"99".repeat(32));
        base.size_bytes = 4096;
        let mut drift = |raw: FimDriftRaw| -> FimEvent {
            let mut out = Vec::new();
            process_drift(
                &raw,
                &path_map,
                Some(&base),
                &mut drift_db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                None,
                None,
                Some(&mut out),
            )
            .unwrap();
            match out.pop() {
                Some(Event::Fim(fe)) => fe,
                other => panic!("{other:?}"),
            }
        };
        let mut raw = fake_raw(dir_key.dev, dir_key.ino, FimOp::Created as u8);
        raw.child_name[..6].copy_from_slice(b"syslog");
        let created = drift(raw);
        assert_eq!(created.new_size, Some(10));
        let m = std::fs::metadata(&child).unwrap();
        let k = InodeKey {
            dev: crate::fim::attach::stat_dev_to_kernel_dev(m.dev()),
            ino: m.ino(),
        };
        assert_eq!(created.file_key, Some(k));
        assert_eq!(path_map.last_size(&k), Some(10), "the child's size");
        assert_eq!(path_map.last_size(&dir_key), None, "not the directory's");
        std::fs::OpenOptions::new()
            .append(true)
            .open(&child)
            .unwrap()
            .write_all(b"a line\n")
            .unwrap();
        let fe = drift(fake_raw(k.dev, k.ino, FimOp::Modified as u8));
        assert_eq!((fe.baseline_size, fe.new_size), (Some(10), Some(17)));
    }

    // ── C4 test 8: process_drift on real-drift emits + appends ──────

    #[test]
    fn process_drift_on_real_drift_emits_event_and_appends_to_log() {
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();

        // Create a real on-disk file with known content so
        // compute_baseline succeeds.
        let watched = dir.path().join("watched.bin");
        std::fs::write(&watched, b"the new content").unwrap();
        let watched_meta = std::fs::metadata(&watched).unwrap();
        use std::os::unix::fs::MetadataExt;
        let key_ino = InodeKey {
            dev: watched_meta.dev(),
            ino: watched_meta.ino(),
        };
        path_map.insert(key_ino, watched.to_string_lossy().to_string());

        let stale_baseline = dummy_baseline(
            &watched.to_string_lossy(),
            // Old hash that intentionally doesn't match
            // "the new content"'s SHA-256.
            &"99".repeat(32),
        );
        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let mut out: Vec<Event> = Vec::new();
        let raw = fake_raw(
            watched_meta.dev(),
            watched_meta.ino(),
            FimOp::Modified as u8,
        );
        let emitted = process_drift(
            &raw,
            &path_map,
            Some(&stale_baseline),
            &mut drift_db,
            &classifier,
            &rate_limiter,
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(emitted, "real drift must emit Event::Fim");
        match out.remove(0) {
            Event::Fim(fe) => {
                assert_eq!(fe.path, watched.to_string_lossy());
                assert_eq!(fe.op, FimOp::Modified);
                assert!(fe.new_sha256.is_some());
            }
            other => panic!("expected Event::Fim, got {other:?}"),
        }
        let body = std::fs::read_to_string(&drift_path).unwrap();
        assert_eq!(body.lines().count(), 1);
        let row: FimDriftEntry = serde_json::from_str(body.trim_end()).unwrap();
        assert!(!row.decision_engine_skipped);
    }

    /// Lot 352 (pre-alpha Phase 4, NN-L-FIM-002): a hard link made to a
    /// watched SUID binary reaches the rules with the new link's path the
    /// kernel walked (`dest_path`), and NN-L-FIM-002 kills where it went. It
    /// was dropped as a no-op (the link changes no content: the hash is the
    /// baseline's), and it named only the source. The ring record carries
    /// the walk ([`decode_record`]): a link record becomes the drift record
    /// and the path, a drift record no path, any other size an error.
    #[test]
    fn a_link_to_a_watched_binary_reaches_the_rules_with_its_new_path() {
        use nn_core::decision::Rule as _;
        use std::os::unix::fs::MetadataExt;
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();
        let watched = dir.path().join("passwd");
        std::fs::write(&watched, b"the setuid binary").unwrap();
        let meta = std::fs::metadata(&watched).unwrap();
        let watched_s = watched.to_string_lossy().to_string();
        path_map.insert(
            InodeKey {
                dev: meta.dev(),
                ino: meta.ino(),
            },
            watched_s.clone(),
        );
        let baseline = dummy_baseline(
            &watched_s,
            &hex::encode(Sha256::digest(b"the setuid binary")),
        );
        let raw = fake_raw(meta.dev(), meta.ino(), FimOp::Linked as u8);
        let mut out: Vec<Event> = Vec::new();
        let emitted = process_record(
            &raw,
            Some("/var/tmp/nn-link"),
            &path_map,
            Some(&baseline),
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(emitted, "a link is no no-op touch");
        let Some(Event::Fim(fe)) = out.pop() else {
            panic!("expected Event::Fim");
        };
        assert_eq!(
            (fe.op, fe.path.as_str()),
            (FimOp::Linked, watched_s.as_str())
        );
        assert_eq!(fe.dest_path.as_deref(), Some("/var/tmp/nn-link"));
        let v = nn_core::fim::rules::NnLFim002NewSuidBinary
            .evaluate(&Event::Fim(fe))
            .expect("NN-L-FIM-002 judges the new link");
        assert_eq!(v.action, nn_model::ResponseAction::KillProcessTree);
        // a link record without the walk (a link INTO a watched directory,
        // whose record is the directory's) is judged as before: no content
        // changed, no event
        let mut out: Vec<Event> = Vec::new();
        let emitted = process_record(
            &raw,
            None,
            &path_map,
            Some(&baseline),
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(!emitted && out.is_empty(), "no event without the walk");

        // the ring: a link record and a drift record told apart by size
        let mut mounts = crate::sensors::open_sensor::MountTable::load();
        let mut link = FimLinkRaw {
            drift: raw,
            root_dev: 0,
            root_ino: 0,
            path_n: 0,
            path_truncated: 1,
            _pad: [0; 5],
            path: [0; 512],
        };
        for (i, name) in [&b"nn-link"[..], b"tmp", b"var"].iter().enumerate() {
            link.path[i * 32..i * 32 + name.len()].copy_from_slice(name);
        }
        link.path_n = 3;
        let (drift, path) = decode_record(bytemuck::bytes_of(&link), &mut mounts).unwrap();
        assert_eq!(drift.op, FimOp::Linked as u8);
        let cut = crate::sensors::open_sensor::CUT_MARK;
        assert_eq!(
            path,
            Some(format!("{cut}/var/tmp/nn-link")),
            "cut: no root reached"
        );
        let (_, none) = decode_record(bytemuck::bytes_of(&raw), &mut mounts).unwrap();
        assert_eq!(none, None);
        assert!(decode_record(&[0u8; 7], &mut mounts).is_err());
    }

    /// External audit FIMR-004: a file renamed over a watched one (the
    /// kernel flags the replaced inode) is checked, once the rename lands,
    /// as a modification of the path: the new content against the
    /// baseline, attributed to the renamer — the event the rules guarding
    /// the path's content consume. The drift row is written through the
    /// drain's lock (FIMP-003).
    #[test]
    fn a_file_renamed_over_a_watched_one_is_checked_as_a_modification() {
        use std::os::unix::fs::MetadataExt;
        let dir = TempDir::new().unwrap();
        let drift_path = dir.path().join("drift.jsonl");
        let drift_db = parking_lot::Mutex::new(
            FimDriftDb::open(
                &drift_path,
                fresh_signing_key(&dir),
                [0u8; 16],
                std::sync::Arc::new(crate::chainlog::NoProtection),
                crate::chainlog::RotationConfig::default(),
            )
            .unwrap(),
        );
        let path_map = InodePathMap::new();
        let watched = dir.path().join("sshd");
        std::fs::write(&watched, b"the real binary").unwrap();
        let old = std::fs::metadata(&watched).unwrap();
        let watched_s = watched.to_string_lossy().to_string();
        path_map.insert(
            InodeKey {
                dev: old.dev(),
                ino: old.ino(),
            },
            watched_s.clone(),
        );
        let baseline = dummy_baseline(&watched_s, &hex::encode(Sha256::digest(b"the real binary")));
        // the trojan, prepared next to it and renamed over it
        let prepared = dir.path().join(".sshd.new");
        std::fs::write(&prepared, b"a trojan").unwrap();
        std::fs::rename(&prepared, &watched).unwrap();

        let mut raw = fake_raw(old.dev(), old.ino(), FimOp::Renamed as u8);
        raw.op_flags = FIM_RENAME_REPLACED;
        raw.modifier_pid = 4242;
        raw.modifier_comm = *b"mv\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let (c, rl) = (DriftClassifier::new(), DriftRateLimiter::new());
        let mut out = Vec::new();
        process_drift(
            &raw,
            &path_map,
            None,
            &mut &drift_db,
            &c,
            &rl,
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(matches!(&out[..], [Event::Fim(fe)] if fe.op == FimOp::Renamed));

        let replaced: Vec<_> = replacement_raws(&path_map)
            .into_iter()
            .filter(|r| r.modifier_pid == 4242)
            .collect();
        assert_eq!(replaced.len(), 1, "one check of the new file");
        let new = key_for_path(&watched).unwrap();
        assert_eq!(
            (replaced[0].target_dev, replaced[0].target_ino),
            (new.dev, new.ino)
        );
        let mut out = Vec::new();
        let emitted = process_drift(
            &replaced[0],
            &path_map,
            Some(&baseline),
            &mut &drift_db,
            &c,
            &rl,
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(emitted);
        match &out[..] {
            [Event::Fim(fe)] => {
                assert_eq!(fe.op, FimOp::Modified);
                assert_eq!(fe.path, watched_s);
                assert_eq!(fe.modifier_pid, 4242);
                assert_eq!(fe.modifier_comm, "mv");
                assert_eq!(fe.new_sha256, Some(Sha256::digest(b"a trojan").into()));
            }
            other => panic!("{other:?}"),
        }
        let rows = std::fs::read_to_string(&drift_path).unwrap();
        assert_eq!(rows.lines().count(), 2, "the rename and the modification");
    }

    /// External audit FIMP-003: an event that happened before a hash of
    /// its path began is answered by that hash; a later one hashes again.
    #[test]
    fn an_event_before_the_last_hash_of_its_path_reuses_it() {
        let dir = TempDir::new().unwrap();
        let f = dir.path().join("big.log");
        let p = f.to_string_lossy().to_string();
        std::fs::write(&f, b"first").unwrap();
        let before = monotonic_ns();
        let first = content_after(&p, before).unwrap();
        std::fs::write(&f, b"second").unwrap();
        // an event older than the hash (by more than the margin) is the
        // same file the hash read
        let old_event = before.saturating_sub(10 * HASH_REUSE_MARGIN_NS);
        assert_eq!(content_after(&p, old_event).unwrap(), first);
        // an event since: read again
        let now = content_after(&p, monotonic_ns()).unwrap();
        assert_eq!(now.sha256, hex::encode(Sha256::digest(b"second")));
        // within the margin: read again too (the hook fires before the change)
        std::fs::write(&f, b"third").unwrap();
        let recent = content_after(&p, monotonic_ns()).unwrap();
        assert_eq!(recent.sha256, hex::encode(Sha256::digest(b"third")));
    }

    /// Lot 369 (the soak of rc5, Debian 13: `apt install cron` after the
    /// agent's start, then a user's `crontab`: no NN-L-FIM-007). A path of
    /// the watch list absent at the start is watched once it is there — the
    /// next look after it appears — and a crontab dropped in it then is
    /// NN-L-FIM-007's, as on a host where cron was there first. On main
    /// the path was never watched (no drain step looked again: fails
    /// there, nothing enrolled). Nothing is enrolled while it is absent,
    /// and the look is bounded.
    #[test]
    fn a_path_of_the_list_absent_at_the_start_is_watched_once_it_appears() {
        use crate::decision::Rule;
        let dir = TempDir::new().unwrap();
        let mut db = drift_db_in(&dir);
        let path_map = InodePathMap::new();
        let spool = dir.path().join("spool/cron/crontabs");
        let spool_s = spool.to_string_lossy().into_owned();
        await_appearance(&path_map, &spool_s);
        await_appearance(&path_map, &spool_s);
        assert!(awaiting_returns(&path_map), "looked at once a second");
        assert_eq!(appeared_paths(&path_map, None).watched, 0, "not there yet");
        assert!(path_map.keys_for_path(&spool_s).is_empty());
        // `apt install cron` makes the spool
        std::fs::create_dir_all(&spool).unwrap();
        assert_eq!(appeared_paths(&path_map, None).watched, 1);
        assert!(!awaiting_returns(&path_map), "watched: no longer awaited");
        let key = key_for_path(&spool).unwrap();
        assert_eq!(path_map.lookup(&key), Some(spool_s.clone()));
        assert_eq!(path_map.class_of(&key), Some(WatchClass::Configured));
        // then the user's crontab: the directory's create event names it
        let mut raw = fake_raw(key.dev, key.ino, FimOp::Created as u8);
        raw.child_name[..6].copy_from_slice(b"tmp.Xy");
        std::fs::write(spool.join("tmp.Xy"), b"17 3 * * * true\n").unwrap();
        let mut out = Vec::new();
        process_drift(
            &raw,
            &path_map,
            None,
            &mut db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        let Some(Event::Fim(mut fe)) = out.pop() else {
            panic!("the crontab's creation is an event")
        };
        fe.path = fe.path.replace(&spool_s, "/var/spool/cron/crontabs");
        let rule = crate::fim::rules::NnLFim007CronDropInCreated::with_fresh_window();
        assert!(
            rule.evaluate(&Event::Fim(fe.clone())).is_some(),
            "NN-L-FIM-007: {fe:?}"
        );
        // bounded
        let m = InodePathMap::new();
        for i in 0..(APPEARING_MAX + 10) {
            await_appearance(&m, &format!("/nonexistent-k369/{i}"));
        }
        assert_eq!(queues(&m, |q| q.appearing.len()), APPEARING_MAX);
    }

    /// Lot 370 (F10-3): the drain's record of `raw` (one event at most).
    fn drift_event(
        raw: &FimDriftRaw,
        path_map: &InodePathMap,
        db: &mut FimDriftDb,
    ) -> Option<FimEvent> {
        let mut out = Vec::new();
        process_drift(
            raw,
            path_map,
            None,
            db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(out.len() <= 1, "{out:?}");
        out.pop().map(|e| match e {
            Event::Fim(fe) => fe,
            other => panic!("{other:?}"),
        })
    }

    /// A create record of the directory `parent` for its child `leaf`, by
    /// `pid`.
    fn create_in(parent: InodeKey, leaf: &[u8], pid: u32) -> FimDriftRaw {
        let mut raw = fake_raw(parent.dev, parent.ino, FimOp::Created as u8);
        raw.child_name[..leaf.len()].copy_from_slice(leaf);
        raw.modifier_pid = pid;
        raw
    }

    /// Lot 370 (F10-3): `/etc/ld.so.preload`, absent at the start (most
    /// hosts), is created — NN-L-FIM-022's event, with its writer, judged
    /// as a modification would be; the file is watched from then on. On
    /// main the path was watched at the next look and nothing was reported:
    /// the act the rule exists for went unseen. The control: an ordinary new
    /// file in `/etc` is no event, no drift row, and is not watched.
    #[test]
    fn ld_so_preload_created_after_the_start_is_fim_022_with_its_writer() {
        use crate::decision::Rule;
        let dir = TempDir::new().unwrap();
        let etc = dir.path().join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        let preload = etc.join("ld.so.preload");
        let preload_s = preload.to_string_lossy().into_owned();
        let path_map = InodePathMap::new();
        let mut db = drift_db_in(&dir);
        await_appearance(&path_map, &preload_s);
        // the look: absent — its directory watched for its creation
        let looked = appeared_paths(&path_map, None);
        assert_eq!((looked.watched, looked.created.len()), (0, 0));
        let etc_key = key_for_path(&etc).unwrap();
        assert_eq!(path_map.class_of(&etc_key), Some(WatchClass::AwaitParent));
        // control: another file created in /etc is no event, and not watched
        std::fs::write(etc.join("hostname.new"), b"h\n").unwrap();
        assert!(
            drift_event(
                &create_in(etc_key, b"hostname.new", 4100),
                &path_map,
                &mut db
            )
            .is_none()
        );
        let other = key_for_path(&etc.join("hostname.new")).unwrap();
        assert_eq!(
            path_map.lookup(&other),
            None,
            "an ordinary file is not watched"
        );
        // nor is a listing of /etc, a rename or an unlink in it
        for op in [
            FimOp::Opened,
            FimOp::Deleted,
            FimOp::Renamed,
            FimOp::Modified,
        ] {
            let raw = fake_raw(etc_key.dev, etc_key.ino, op as u8);
            assert!(drift_event(&raw, &path_map, &mut db).is_none(), "{op:?}");
        }
        // the creation: the hook runs before the file is made
        let raw = create_in(etc_key, b"ld.so.preload", 4242);
        std::fs::write(&preload, b"/tmp/.x/libhook.so\n").unwrap();
        let mut fe = drift_event(&raw, &path_map, &mut db).expect("the creation is an event");
        assert_eq!(fe.op, FimOp::Created);
        assert_eq!(fe.path, preload_s);
        assert_eq!(fe.modifier_pid, 4242, "the writer named");
        fe.path = "/etc/ld.so.preload".to_string();
        let v = crate::fim::rules::NnLFim022LdSoPreloadModified
            .evaluate(&Event::Fim(fe))
            .expect("NN-L-FIM-022");
        assert_eq!(v.severity, nn_model::Severity::Critical);
        // watched as a path of the list, no longer awaited; the directory
        // no longer watched after the next look; no second event
        let key = key_for_path(&preload).unwrap();
        assert_eq!(path_map.class_of(&key), Some(WatchClass::Configured));
        assert!(!awaiting_returns(&path_map));
        let looked = appeared_paths(&path_map, None);
        assert!(looked.created.is_empty(), "reported once");
        assert_eq!(path_map.class_of(&etc_key), None);
    }

    /// Lot 373 (named, the rc7 soak's NN-L-FIM-024 Critical at every boot):
    /// a bait of the tmpfs `/run/northnarrow` the agent's boot sweep
    /// re-creates — told to the drain before it is watched — is watched with
    /// no event while it holds that inode with what the agent wrote (on main
    /// the look reported it "created with no record, writer unknown"). The
    /// same path holding another inode, or other content, is still a
    /// creation at the next look; with the bait's own content NN-L-FIM-024
    /// records that one High ("writer unknown"), with any other Critical.
    #[test]
    fn the_agent_s_own_runtime_bait_is_no_creation_by_an_unknown_writer() {
        use crate::decision::Rule;
        use crate::fim::honeypot::{bait_content, render_bait};
        let rule = crate::fim::rules::NnLFim024AntiTamperHoneypotModified::new(1);
        let template = bait_content("/run/northnarrow/pause.flag").unwrap();
        let own = render_bait(
            template,
            std::time::UNIX_EPOCH + Duration::from_secs(1_795_000_000),
        );
        let sha = |b: &str| hex::encode(Sha256::digest(b.as_bytes()));
        // (what the agent noted, what the path holds at the look)
        for case in ["own", "other inode", "other content"] {
            let dir = TempDir::new().unwrap();
            let run = dir.path().join("run/northnarrow");
            std::fs::create_dir_all(&run).unwrap();
            let bait = run.join("pause.flag");
            let bait_s = bait.to_string_lossy().into_owned();
            let path_map = InodePathMap::new();
            let mut db = drift_db_in(&dir);
            await_appearance(&path_map, &bait_s);
            appeared_paths(&path_map, None);
            // the sweep: created, noted, then watched
            std::fs::write(&bait, &own).unwrap();
            let made = key_for_path(&bait).unwrap();
            note_own_creation(&path_map, &bait_s, made, &sha(&own));
            match case {
                "own" => {}
                "other inode" => {
                    // the agent's inode kept (renamed aside), so the new
                    // file cannot be given its number again
                    std::fs::rename(&bait, run.join("held")).unwrap();
                    std::fs::write(&bait, &own).unwrap();
                }
                _ => std::fs::write(&bait, own.replace("paused=false", "paused=true")).unwrap(),
            }
            let now = key_for_path(&bait).unwrap();
            let first = appeared_paths(&path_map, None);
            if case == "own" {
                assert!(first.created.is_empty(), "{case}");
                assert_eq!(first.watched, 1, "{case}");
                assert_eq!(path_map.class_of(&made), Some(WatchClass::Configured));
                assert!(appeared_paths(&path_map, None).created.is_empty());
                assert!(!awaiting_returns(&path_map), "no longer awaited");
                continue;
            }
            // one look waits for a record, the next reports it
            assert!(first.created.is_empty(), "{case}");
            let created = appeared_paths(&path_map, None).created;
            assert_eq!(created, vec![now], "{case}");
            let mut fe = drift_event(&returned_raw(now), &path_map, &mut db).expect("an event");
            // the rule reads the drain's path, the bait's
            let kept_path = fe.path.clone();
            assert_eq!((fe.op, fe.modifier_pid), (FimOp::Created, 0), "{case}");
            fe.path = "/run/northnarrow/pause.flag".to_string();
            nn_core::fim::unknown_writer::keep(&fe, {
                let bytes = std::fs::read(&kept_path).unwrap();
                nn_core::fim::baits::is_bait_rendering(&fe.path, &bytes)
            });
            let v = rule.evaluate(&Event::Fim(fe)).expect("NN-L-FIM-024");
            let want = if case == "other inode" {
                nn_model::Severity::High
            } else {
                nn_model::Severity::Critical
            };
            assert_eq!(v.severity, want, "{case}");
            assert!(v.reasoning.contains("writer unknown"), "{case}");
        }
    }

    /// Lot 373: a creation no record reported of a bait is read for its
    /// content through its inode — the bait's own bytes (hashed to the
    /// event's content) are told; another content, another inode at the
    /// path, a content the event's hash does not match are not.
    #[test]
    fn an_unknown_writer_s_bait_is_read_for_its_own_content() {
        use crate::fim::honeypot::{bait_content, render_bait};
        const BAIT: &str = "/run/northnarrow/pause.flag";
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("pause.flag");
        let own = render_bait(
            bait_content(BAIT).unwrap(),
            std::time::UNIX_EPOCH + Duration::from_secs(1_795_000_000),
        );
        std::fs::write(&file, &own).unwrap();
        let key = key_for_path(&file).unwrap();
        let hash = |b: &[u8]| -> [u8; 32] { Sha256::digest(b).into() };
        let event = |key: InodeKey, sha: [u8; 32]| FimEvent {
            timestamp_ns: 1,
            path: file.to_string_lossy().into_owned(),
            op: FimOp::Created,
            new_sha256: Some(sha),
            baseline_sha256: None,
            new_size: None,
            baseline_size: None,
            modifier_exe: None,
            modifier_pid: 0,
            modifier_uid: 0,
            modifier_comm: String::new(),
            dest_path: None,
            child_truncated: false,
            wide_coverage: false,
            owner_uid: None,
            reader_dac_capable: false,
            capability: None,
            attrs: None,
            file_key: Some(key),
            is_dir: false,
            moved_in: false,
            appends_only: false,
            one_writer: false,
            truncated_by_another: false,
            unchanged_since_read: false,
            renamed_away: false,
            modifier_start: 0,
        };
        let own_sha = hash(own.as_bytes());
        assert!(
            holds_own_bait_at(&event(key, own_sha), BAIT),
            "the bait's own bytes"
        );
        assert!(
            !holds_own_bait_at(&event(key, hash(b"other")), BAIT),
            "the hash differs"
        );
        let other = InodeKey {
            dev: key.dev,
            ino: key.ino + 1,
        };
        assert!(
            !holds_own_bait_at(&event(other, own_sha), BAIT),
            "another inode"
        );
        assert!(
            !holds_own_bait_at(&event(key, own_sha), "/run/northnarrow/unload.signal"),
            "another bait's content"
        );
        let hostile = own.replace("paused=false", "paused=true");
        std::fs::write(&file, &hostile).unwrap();
        assert!(
            !holds_own_bait_at(&event(key, hash(hostile.as_bytes())), BAIT),
            "a hostile content"
        );
        // through a link: not read
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let mut via = event(key, hash(hostile.as_bytes()));
        via.path = link.to_string_lossy().into_owned();
        std::fs::write(&file, &own).unwrap();
        via.new_sha256 = Some(own_sha);
        assert!(!holds_own_bait_at(&via, BAIT), "a link");
    }

    /// Lot 370 (F10-3): root's `authorized_keys` on a host with no
    /// `/root/.ssh` — the directory made (no record: a `mkdir`), then the
    /// key file: the look moves the watch into the new directory, and the
    /// creation is NN-L-FIM-004's with its writer. Made within the second
    /// of the directory (no record), the next look but one reports it, its
    /// writer unknown — never watched in silence (main).
    #[test]
    fn root_authorized_keys_created_after_the_start_is_fim_004() {
        use crate::decision::Rule;
        let judge = |mut fe: FimEvent| {
            fe.path = "/root/.ssh/authorized_keys".to_string();
            crate::fim::rules::NnLFim004AuthorizedKeysModified.evaluate(&Event::Fim(fe))
        };
        for recorded in [true, false] {
            let dir = TempDir::new().unwrap();
            let root = dir.path().join("root");
            std::fs::create_dir_all(&root).unwrap();
            let ssh = root.join(".ssh");
            let keys = ssh.join("authorized_keys");
            let keys_s = keys.to_string_lossy().into_owned();
            let path_map = InodePathMap::new();
            let mut db = drift_db_in(&dir);
            await_appearance(&path_map, &keys_s);
            appeared_paths(&path_map, None);
            let root_key = key_for_path(&root).unwrap();
            assert_eq!(path_map.class_of(&root_key), Some(WatchClass::AwaitParent));
            std::fs::create_dir(&ssh).unwrap();
            if recorded {
                appeared_paths(&path_map, None);
                let ssh_key = key_for_path(&ssh).unwrap();
                assert_eq!(path_map.class_of(&ssh_key), Some(WatchClass::AwaitParent));
                assert_eq!(path_map.class_of(&root_key), None, "moved down");
                let raw = create_in(ssh_key, b"authorized_keys", 5151);
                std::fs::write(&keys, b"ssh-ed25519 AAAA intruder\n").unwrap();
                let fe = drift_event(&raw, &path_map, &mut db).expect("an event");
                assert_eq!((fe.op, fe.modifier_pid), (FimOp::Created, 5151));
                assert!(judge(fe).is_some(), "NN-L-FIM-004");
                assert!(appeared_paths(&path_map, None).created.is_empty());
            } else {
                std::fs::write(&keys, b"ssh-ed25519 AAAA intruder\n").unwrap();
                // found: one look waits for a record of it
                assert!(appeared_paths(&path_map, None).created.is_empty());
                let created = appeared_paths(&path_map, None).created;
                let key = key_for_path(&keys).unwrap();
                assert_eq!(created, vec![key]);
                let fe = drift_event(&returned_raw(key), &path_map, &mut db).expect("an event");
                assert_eq!(
                    (fe.op, fe.modifier_pid),
                    (FimOp::Created, 0),
                    "writer unknown"
                );
                assert!(judge(fe).is_some(), "NN-L-FIM-004");
                assert!(!awaiting_returns(&path_map));
            }
            assert_eq!(
                path_map.class_of(&key_for_path(&keys).unwrap()),
                Some(WatchClass::Configured)
            );
        }
    }

    /// Lot 370 (F10-3, the mini-hunt): a file of the list renamed into place
    /// (`mv x /etc/ld.so.preload`: the rename's record on the watched
    /// directory, with the new name) is its creation, with its writer; one
    /// linked into place (`ln`: the directory's record has no name) is found
    /// by the look, an event at the next one, its writer unknown.
    #[test]
    fn a_watched_file_renamed_or_linked_into_place_is_its_creation() {
        let dir = TempDir::new().unwrap();
        let etc = dir.path().join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        let path_map = InodePathMap::new();
        let mut db = drift_db_in(&dir);
        let preload = etc.join("ld.so.preload");
        await_appearance(&path_map, &preload.to_string_lossy());
        appeared_paths(&path_map, None);
        let etc_key = key_for_path(&etc).unwrap();
        let mut raw = create_in(etc_key, b"ld.so.preload", 6161);
        raw.op = FimOp::Renamed as u8;
        std::fs::write(etc.join("staged"), b"/x.so\n").unwrap();
        std::fs::rename(etc.join("staged"), &preload).unwrap();
        let fe = drift_event(&raw, &path_map, &mut db).expect("renamed into place");
        assert_eq!((fe.op, fe.modifier_pid), (FimOp::Created, 6161));
        // linked: no record names it — the look does
        let keys = etc.join("authorized_keys2");
        await_appearance(&path_map, &keys.to_string_lossy());
        appeared_paths(&path_map, None);
        std::fs::write(dir.path().join("k"), b"key\n").unwrap();
        std::fs::hard_link(dir.path().join("k"), &keys).unwrap();
        let linked = fake_raw(etc_key.dev, etc_key.ino, FimOp::Linked as u8);
        assert!(drift_event(&linked, &path_map, &mut db).is_none());
        assert!(appeared_paths(&path_map, None).created.is_empty());
        assert_eq!(
            appeared_paths(&path_map, None).created,
            vec![key_for_path(&keys).unwrap()]
        );
    }

    /// External audit FIMP-004: re-enrolling a path watches the inode it
    /// holds now and forgets the ones it held — a replaced file, a path
    /// that appeared since boot.
    #[test]
    fn reenrolling_a_path_watches_its_current_inode_only() {
        let dir = TempDir::new().unwrap();
        let map = InodePathMap::new();
        let f = dir.path().join("sshd_config");
        let fs_ = f.to_string_lossy().to_string();
        assert!(!reenroll_path(&fs_, &map, None), "nothing there yet");
        std::fs::write(&f, b"a").unwrap();
        assert!(reenroll_path(&fs_, &map, None), "appeared since boot");
        let old_key = key_for_path(&f).unwrap();
        assert_eq!(map.lookup(&old_key), Some(fs_.clone()));
        let tmp = dir.path().join("sshd_config.new");
        std::fs::write(&tmp, b"b").unwrap();
        std::fs::rename(&tmp, &f).unwrap();
        assert!(reenroll_path(&fs_, &map, None));
        let new_key = key_for_path(&f).unwrap();
        assert_eq!(map.lookup(&new_key), Some(fs_.clone()));
        assert_eq!(map.lookup(&old_key), None, "the old inode forgotten");
        assert_eq!(map.keys_for_path(&fs_), vec![new_key]);
    }

    /// External audit FIMP-005: a watched file renamed away stops
    /// resolving to the watched path; a file renamed over the watched
    /// path is watched in its place.
    #[test]
    fn renamed_watched_file_stops_resolving_to_old_path() {
        let dir = TempDir::new().unwrap();
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            fresh_signing_key(&dir),
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();
        let watched = dir.path().join("authorized_keys");
        std::fs::write(&watched, b"ssh-ed25519 AAAA admin\n").unwrap();
        let old = key_for_path(&watched).unwrap();
        let watched_str = watched.to_string_lossy().to_string();
        path_map.insert(old, watched_str.clone());

        // mv authorized_keys authorized_keys.bak
        std::fs::rename(&watched, dir.path().join("authorized_keys.bak")).unwrap();
        let raw = fake_raw(old.dev, old.ino, FimOp::Renamed as u8);
        let _ = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            None,
        );
        assert_eq!(
            path_map.lookup(&old),
            None,
            "the moved inode is no longer the watched path"
        );

        // Moved back: the file is watched again (and drift-checked as a
        // creation) once the drain looks for returns.
        assert!(queues(&path_map, |q| {
            q.awaiting_return
                .iter()
                .any(|(p, c)| *p == watched_str && *c == WatchClass::Configured)
        }));
        std::fs::rename(dir.path().join("authorized_keys.bak"), &watched).unwrap();
        let back = key_for_path(&watched).unwrap();
        assert!(returned_paths(&path_map, None).contains(&back));
        assert_eq!(
            path_map.lookup(&back).as_deref(),
            Some(watched_str.as_str())
        );
        assert!(!queues(&path_map, |q| q
            .awaiting_return
            .iter()
            .any(|(p, _)| *p == watched_str)));
        let raw = returned_raw(back);
        assert_eq!(raw.op, FimOp::Created as u8);
        assert_eq!((raw.target_dev, raw.target_ino), (back.dev, back.ino));
        // Away again, for the rename-over case below.
        std::fs::rename(&watched, dir.path().join("authorized_keys.bak")).unwrap();
        let raw = fake_raw(back.dev, back.ino, FimOp::Renamed as u8);
        let _ = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            None,
        );

        // A new file renamed over the watched path is watched in its place.
        let fresh = dir.path().join("authorized_keys.new");
        std::fs::write(&fresh, b"ssh-ed25519 BBBB admin\n").unwrap();
        std::fs::write(&watched, b"placeholder\n").unwrap();
        let placeholder = key_for_path(&watched).unwrap();
        path_map.insert(placeholder, watched_str.clone());
        std::fs::rename(&fresh, &watched).unwrap();
        let new = key_for_path(&watched).unwrap();
        let raw = fake_raw(placeholder.dev, placeholder.ino, FimOp::Renamed as u8);
        let _ = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            None,
        );
        assert_eq!(path_map.lookup(&placeholder), None);
        assert_eq!(path_map.lookup(&new).as_deref(), Some(watched_str.as_str()));
    }

    /// External audit FIMP-005: the hook fires before the rename lands; a
    /// drain that runs first keeps the inode, and the retry settles it.
    #[test]
    fn rename_seen_before_it_lands_is_settled_by_the_retry() {
        let dir = TempDir::new().unwrap();
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            fresh_signing_key(&dir),
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();
        let watched = dir.path().join("sshd_config");
        std::fs::write(&watched, b"PermitRootLogin no\n").unwrap();
        let key = key_for_path(&watched).unwrap();
        path_map.insert(key, watched.to_string_lossy().to_string());
        let raw = fake_raw(key.dev, key.ino, FimOp::Renamed as u8);
        let _ = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            None,
        );
        assert!(
            path_map.lookup(&key).is_some(),
            "not moved yet: still watched"
        );
        std::fs::rename(&watched, dir.path().join("sshd_config.orig")).unwrap();
        retry_pending_enrollments(&path_map, None);
        assert_eq!(path_map.lookup(&key), None);
    }

    /// Lot 376 (mutation guard): a rotation whose rename record the drain
    /// read before it landed is settled by the retry — and the file put at
    /// the path then is checked as the renamer's change there too, with its
    /// size read as it is watched.
    #[test]
    fn a_rotation_seen_before_it_lands_is_checked_by_the_retry() {
        let dir = TempDir::new().unwrap();
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            fresh_signing_key(&dir),
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();
        let log = dir.path().join("syslog");
        std::fs::write(&log, vec![b'x'; 4_000]).unwrap();
        let key = key_for_path(&log).unwrap();
        path_map.insert(key, log.to_string_lossy().to_string());
        let mut raw = fake_raw(key.dev, key.ino, FimOp::Renamed as u8);
        raw.modifier_pid = 4_200;
        let _ = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            None,
        );
        assert!(path_map.lookup(&key).is_some(), "not moved yet");
        // logrotate's `create` lands
        std::fs::rename(&log, dir.path().join("syslog.1")).unwrap();
        std::fs::write(&log, b"").unwrap();
        retry_pending_enrollments(&path_map, None);
        let new = key_for_path(&log).unwrap();
        let checks: Vec<_> = replacement_raws(&path_map)
            .into_iter()
            .filter(|r| r.modifier_pid == 4_200)
            .collect();
        assert_eq!(checks.len(), 1, "the renamer's check of the new file");
        assert_eq!(
            (checks[0].target_dev, checks[0].target_ino),
            (new.dev, new.ino)
        );
        assert_eq!(path_map.last_size(&new), Some(0), "measured as watched");
    }

    /// External audit FIMP-006: a drift log that cannot be written must not
    /// keep the event from the rules.
    #[test]
    fn drift_append_failure_still_emits_event() {
        let dir = TempDir::new().unwrap();
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            fresh_signing_key(&dir),
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        // Every append now fails (EISDIR), whoever runs the test.
        let _ = std::fs::remove_file(&drift_path);
        std::fs::create_dir(&drift_path).unwrap();

        let path_map = InodePathMap::new();
        let watched = dir.path().join("watched.bin");
        std::fs::write(&watched, b"the new content").unwrap();
        let key = key_for_path(&watched).unwrap();
        path_map.insert(key, watched.to_string_lossy().to_string());
        let stale = dummy_baseline(&watched.to_string_lossy(), &"99".repeat(32));
        let mut out: Vec<Event> = Vec::new();
        let emitted = process_drift(
            &fake_raw(key.dev, key.ino, FimOp::Modified as u8),
            &path_map,
            Some(&stale),
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            Some(&mut out),
        )
        .expect("an unwritable drift log is not a processing error");
        assert!(emitted);
        assert!(matches!(out.first(), Some(Event::Fim(_))), "{out:?}");
    }

    // ── C4 test 9: process_drift on no-real-drift skips silently ────

    #[test]
    fn process_drift_silently_skips_when_sha_matches_baseline() {
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();

        let watched = dir.path().join("watched.bin");
        std::fs::write(&watched, b"same content").unwrap();
        let watched_meta = std::fs::metadata(&watched).unwrap();
        use std::os::unix::fs::MetadataExt;
        let key_ino = InodeKey {
            dev: watched_meta.dev(),
            ino: watched_meta.ino(),
        };
        path_map.insert(key_ino, watched.to_string_lossy().to_string());

        // Baseline whose SHA matches the file content exactly.
        let mut h = Sha256::new();
        h.update(b"same content");
        let matching_sha = hex::encode(h.finalize());
        let mut matching_baseline = dummy_baseline(&watched.to_string_lossy(), &matching_sha);
        // ... and the same mode and owner (Wave 2: those are compared too).
        matching_baseline.mode = format!("0o{:o}", watched_meta.mode() & 0o7777);
        matching_baseline.uid = watched_meta.uid();
        matching_baseline.gid = watched_meta.gid();

        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let mut out: Vec<Event> = Vec::new();
        let raw = fake_raw(
            watched_meta.dev(),
            watched_meta.ino(),
            FimOp::Modified as u8,
        );
        let emitted = process_drift(
            &raw,
            &path_map,
            Some(&matching_baseline),
            &mut drift_db,
            &classifier,
            &rate_limiter,
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(!emitted, "no-op drift (hash matches) must not emit");
        assert!(out.is_empty(), "no event must be sent");
        // Drift log also empty — no point recording a no-op.
        assert!(!drift_path.exists() || std::fs::read_to_string(&drift_path).unwrap().is_empty());
    }

    // ── C4 test 10: rate-limited drift still records to audit chain ─

    #[test]
    fn process_drift_rate_limited_records_audit_chain_with_skipped_flag() {
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();

        let watched = dir.path().join("watched.bin");
        std::fs::write(&watched, b"new content").unwrap();
        let watched_meta = std::fs::metadata(&watched).unwrap();
        use std::os::unix::fs::MetadataExt;
        let key_ino = InodeKey {
            dev: watched_meta.dev(),
            ino: watched_meta.ino(),
        };
        path_map.insert(key_ino, watched.to_string_lossy().to_string());
        let stale_baseline = dummy_baseline(&watched.to_string_lossy(), &"99".repeat(32));

        let classifier = DriftClassifier::new();
        // Zero Medium tokens → first Modified drift suppressed.
        let rate_limiter = DriftRateLimiter::with_caps(50, 0);
        let mut out: Vec<Event> = Vec::new();
        let raw = fake_raw(
            watched_meta.dev(),
            watched_meta.ino(),
            FimOp::Modified as u8,
        );
        // The writer is dpkg, running: the only drift the buckets pace
        // (review 76; NN-AUD-284: during the transaction).
        let proc_root = dir.path().join("proc");
        running_proc(&proc_root, raw.modifier_pid);
        let lineage = AuthSessionTracker::new(&proc_root);
        lineage.ingest_spawn(raw.modifier_pid, 1, "/usr/bin/dpkg", 0);
        let emitted = process_drift(
            &raw,
            &path_map,
            Some(&stale_baseline),
            &mut drift_db,
            &classifier,
            &rate_limiter,
            None,
            Some(&lineage),
            Some(&mut out),
        )
        .unwrap();
        assert!(!emitted, "throttled drift must NOT emit Event::Fim");
        assert!(out.is_empty(), "no event must be sent");
        // BUT drift log MUST contain the row with skipped flag.
        let body = std::fs::read_to_string(&drift_path).unwrap();
        assert_eq!(body.lines().count(), 1);
        let row: FimDriftEntry = serde_json::from_str(body.trim_end()).unwrap();
        assert!(row.decision_engine_skipped, "audit chain MUST record");
        assert_eq!(row.skip_reason, "rate_limit:tier_medium");
    }

    /// Review 76: spent buckets no longer let any other writer skip the
    /// rules. Root wrote 60 throwaway files in /etc/cron.d, and the real
    /// drop-in after them never reached NN-L-FIM-007.
    /// Lot 344 (named, the alpha's false positives): a drift record carries
    /// its writer's fork record when the writer executed nothing since its
    /// fork (the open sensor's since lot 340). Taught to the lineage before
    /// the record is judged, a writer gone (no `/proc`) is read as the
    /// program its forker ran — the drift's writer was "unknown" — and the
    /// forker's own record (rsync's receiver: a fork of a fork) reaches the
    /// exec; a writer gone that executed is read from its exec record.
    /// Nothing known, nothing invented; the kernel's append-only bits reach
    /// the event only on a `Modified`, both together.
    #[test]
    fn a_drift_carries_its_writer_s_fork_record_and_how_it_wrote() {
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();
        let watched = dir.path().join("watched.log");
        std::fs::write(&watched, b"after").unwrap();
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(&watched).unwrap();
        path_map.insert(
            InodeKey {
                dev: meta.dev(),
                ino: meta.ino(),
            },
            watched.to_string_lossy().to_string(),
        );
        let baseline = dummy_baseline(&watched.to_string_lossy(), &"99".repeat(32));
        let mut run = |raw: &FimDriftRaw, lineage: &AuthSessionTracker| -> FimEvent {
            teach_fork(raw, Some(lineage));
            let mut out: Vec<Event> = Vec::new();
            process_drift(
                raw,
                &path_map,
                Some(&baseline),
                &mut drift_db,
                &DriftClassifier::new(),
                &DriftRateLimiter::with_caps(100, 100),
                None,
                Some(lineage),
                Some(&mut out),
            )
            .unwrap();
            match out.pop() {
                Some(Event::Fim(fe)) => fe,
                other => panic!("{other:?}"),
            }
        };
        let mut raw = fake_raw(meta.dev(), meta.ino(), FimOp::Modified as u8);
        let t = raw.timestamp_ns;
        // a pid no process holds here: the writer is gone
        raw.modifier_pid = 4_000_007;
        // rsync's receiver: a fork of its generator, itself a fork of rsync
        let lineage = AuthSessionTracker::new(dir.path().join("no-proc"));
        lineage.ingest_spawn(4_000_005, 1, "/usr/bin/rsync", t - 3_000);
        raw.fork_ppid = 4_000_006;
        raw.fork_start = t - 1_000;
        raw.fork_pppid = 4_000_005;
        raw.fork_parent_start = t - 2_000;
        let fe = run(&raw, &lineage);
        assert_eq!(fe.modifier_exe.as_deref(), Some("/usr/bin/rsync"));
        // each record at its own start: a forker forked before its own
        // forker executed rsync runs what that one ran then (not known
        // here), not rsync
        let late = AuthSessionTracker::new(dir.path().join("no-proc"));
        late.ingest_spawn(4_000_005, 1, "/usr/bin/rsync", t - 1_500);
        assert_eq!(run(&raw, &late).modifier_exe, None);
        // lot 360 (the review of #568, F1): the generator's pid held earlier
        // by curl (its exec still cached), its own record since a later
        // process's: the writer's record names the generator's start, which
        // is not curl's — curl is lent to no drift
        let reused = AuthSessionTracker::new(dir.path().join("no-proc"));
        reused.ingest_spawn(4_000_005, 1, "/usr/bin/rsync", t - 3_000);
        reused.ingest_exec(4_000_006, 1, "/usr/bin/curl", &[], t - 5_000, t - 5_000, 0);
        reused.ingest_kernel_fork(4_000_006, t + 1_000, (4_000_009, 0), 0, t + 2_000);
        assert_eq!(run(&raw, &reused).modifier_exe, None, "not curl's");
        // no fork record and no exec record: not known, as before
        let mut bare = fake_raw(meta.dev(), meta.ino(), FimOp::Modified as u8);
        let fresh = AuthSessionTracker::new(dir.path().join("no-proc"));
        bare.modifier_pid = 4_000_008;
        assert_eq!(run(&bare, &fresh).modifier_exe, None);
        // a writer gone that executed: its exec record (it had none: /proc)
        let gone = AuthSessionTracker::new(dir.path().join("no-proc"));
        gone.ingest_spawn(4_000_008, 1, "/usr/bin/dd", t - 500);
        assert_eq!(
            run(&bare, &gone).modifier_exe.as_deref(),
            Some("/usr/bin/dd")
        );
        // the kernel's write shape: both bits, on a Modified only
        let mut w = bare;
        w.op_flags = FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER;
        assert!(run(&w, &fresh).appends_only);
        w.op_flags = FIM_WRITE_APPEND_ONLY;
        assert!(!run(&w, &fresh).appends_only);
        w.op_flags = FIM_WRITE_ONE_WRITER;
        assert!(!run(&w, &fresh).appends_only);
        assert!(!appends_only(
            &FimDriftRaw {
                op_flags: FIM_WRITE_APPEND_ONLY | FIM_WRITE_ONE_WRITER,
                ..bare
            },
            FimOp::Created
        ));
    }

    #[test]
    fn process_drift_never_throttles_a_writer_outside_the_package_manager() {
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let path_map = InodePathMap::new();
        let watched = dir.path().join("watched.bin");
        std::fs::write(&watched, b"new content").unwrap();
        let watched_meta = std::fs::metadata(&watched).unwrap();
        use std::os::unix::fs::MetadataExt;
        path_map.insert(
            InodeKey {
                dev: watched_meta.dev(),
                ino: watched_meta.ino(),
            },
            watched.to_string_lossy().to_string(),
        );
        let stale_baseline = dummy_baseline(&watched.to_string_lossy(), &"99".repeat(32));
        // Both buckets empty, as after a burst of throwaway writes.
        let rate_limiter = DriftRateLimiter::with_caps(0, 0);
        // The writer is a shell under sshd, not a package manager.
        let lineage = AuthSessionTracker::new(dir.path().join("no-proc"));
        let mut raw = fake_raw(
            watched_meta.dev(),
            watched_meta.ino(),
            FimOp::Modified as u8,
        );
        raw.modifier_comm = *b"sh\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        lineage.ingest_spawn(raw.modifier_pid, 4000, "/usr/bin/dash", 0);
        lineage.ingest_spawn(4000, 1, "/usr/sbin/sshd", 0);
        let mut out: Vec<Event> = Vec::new();
        let emitted = process_drift(
            &raw,
            &path_map,
            Some(&stale_baseline),
            &mut drift_db,
            &DriftClassifier::new(),
            &rate_limiter,
            None,
            Some(&lineage),
            Some(&mut out),
        )
        .unwrap();
        assert!(emitted, "the drift must reach the rules");
        assert_eq!(out.len(), 1);
        let body = std::fs::read_to_string(&drift_path).unwrap();
        let row: FimDriftEntry = serde_json::from_str(body.trim_end()).unwrap();
        assert!(!row.decision_engine_skipped);
        assert!(row.skip_reason.is_empty());
    }

    /// `<proc_root>/<pid>` of a running process.
    fn running_proc(proc_root: &Path, pid: u32) {
        let d = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("stat"),
            format!("{pid} (p) S 1 {pid} {pid} 0 -1 0\n"),
        )
        .unwrap();
    }

    /// External audit NN-AUD-284 (FIMR-010): the buckets pace only a
    /// package transaction's burst. A writer under `mandb` (any user runs
    /// it) and one a finished dpkg left behind are not paced, so neither
    /// can spend the buckets to keep its next write from the rules.
    #[test]
    fn process_drift_paces_only_a_running_package_transaction() {
        let dir = TempDir::new().unwrap();
        let mut drift_db = drift_db_in(&dir);
        let path_map = InodePathMap::new();
        let watched = dir.path().join("watched.bin");
        std::fs::write(&watched, b"new content").unwrap();
        let key = key_for_path(&watched).unwrap();
        path_map.insert(key, watched.to_string_lossy().to_string());
        let stale_baseline = dummy_baseline(&watched.to_string_lossy(), &"99".repeat(32));
        let proc_root = dir.path().join("proc");
        let lineage = AuthSessionTracker::new(&proc_root);
        let raw = fake_raw(key.dev, key.ino, FimOp::Modified as u8);
        // mandb (running) → the writer; dpkg exited ten minutes before the
        // write → another writer.
        lineage.ingest_spawn(7001, 1, "/usr/bin/mandb", 1);
        running_proc(&proc_root, 7001);
        lineage.ingest_spawn(7002, 7001, "/usr/bin/crontab", 2);
        lineage.ingest_spawn(7101, 1, "/usr/bin/dpkg", raw.timestamp_ns - 600_000_000_000);
        lineage.ingest_spawn(7102, 7101, "/bin/sh", raw.timestamp_ns - 599_000_000_000);
        for writer in [7002, 7102] {
            let mut raw = raw;
            raw.modifier_pid = writer;
            let mut out = Vec::new();
            let emitted = process_drift(
                &raw,
                &path_map,
                Some(&stale_baseline),
                &mut drift_db,
                &DriftClassifier::new(),
                &DriftRateLimiter::with_caps(0, 0),
                None,
                Some(&lineage),
                Some(&mut out),
            )
            .unwrap();
            assert!(emitted, "writer {writer}: the drift must reach the rules");
        }
        assert!(
            drift_rows(&dir)
                .iter()
                .all(|r| r["decision_engine_skipped"] == false)
        );
    }

    /// External audit NN-AUD-285 (FIMR-011): each event names the file it
    /// is about — a child as found at its path (not yet there, there, moved
    /// in, or the name still holding the file a rename replaces), a
    /// watched file by its own inode, a watched directory as one.
    #[test]
    fn events_name_the_file_they_are_about() {
        let dir = TempDir::new().unwrap();
        let mut db = drift_db_in(&dir);
        let spool = dir.path().join("crontabs");
        std::fs::create_dir(&spool).unwrap();
        let dir_key = InodeKey { dev: 0x99, ino: 9 };
        let path_map = InodePathMap::new();
        path_map.insert(dir_key, spool.to_string_lossy().into_owned());
        // the user's crontab before the install, watched
        std::fs::write(spool.join("nn"), b"# old\n").unwrap();
        let old = key_for_path(&spool.join("nn")).unwrap();
        path_map.insert(old, spool.join("nn").to_string_lossy().into_owned());
        let child = |leaf: &[u8], op: FimOp| {
            let mut raw = fake_raw(dir_key.dev, dir_key.ino, op as u8);
            raw.child_name[..leaf.len()].copy_from_slice(leaf);
            raw
        };
        let mut run = |raw: FimDriftRaw| {
            let mut out = Vec::new();
            process_drift(
                &raw,
                &path_map,
                None,
                &mut db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                None,
                None,
                Some(&mut out),
            )
            .unwrap();
            match out.pop() {
                Some(Event::Fim(fe)) => (fe.file_key, fe.moved_in, fe.is_dir),
                other => panic!("expected one FIM event, got {other:?}"),
            }
        };
        // created, read before it exists
        assert_eq!(run(child(b"tmp.A", FimOp::Created)), (None, false, false));
        std::fs::write(spool.join("tmp.A"), b"* * * * * true\n").unwrap();
        let tmp = key_for_path(&spool.join("tmp.A")).unwrap();
        // created, read once there
        assert_eq!(
            run(child(b"tmp.A", FimOp::Created)),
            (Some(tmp), false, false)
        );
        // a write of the enrolled file: its own inode
        assert_eq!(
            run(fake_raw(tmp.dev, tmp.ino, FimOp::Modified as u8)).0,
            Some(tmp)
        );
        // moved over the old crontab, read before the rename landed
        assert_eq!(run(child(b"nn", FimOp::Renamed)), (None, true, false));
        std::fs::rename(spool.join("tmp.A"), spool.join("nn")).unwrap();
        // … and after: the temporary file's inode
        assert_eq!(run(child(b"nn", FimOp::Renamed)), (Some(tmp), true, false));
        // the spool directory's own setattr
        assert_eq!(
            run(fake_raw(dir_key.dev, dir_key.ino, FimOp::Modified as u8)),
            (Some(dir_key), false, true)
        );
    }

    /// NN-AUD-285, end to end: the events the drain emits for a `crontab`
    /// install (each read at its worst moment) give NN-L-FIM-007 one
    /// verdict, and those of two drop-ins written by one process (`cp a b
    /// /etc/cron.d/`) two — whether or not the drain read them in time.
    /// The temp directory stands for the cron directory.
    #[test]
    fn a_crontab_install_is_one_verdict_and_two_dropins_are_two() {
        use crate::decision::Rule;
        let dir = TempDir::new().unwrap();
        let mut db = drift_db_in(&dir);
        let path_map = InodePathMap::new();
        let watched = |name: &str, ino: u64| {
            let d = dir.path().join(name);
            std::fs::create_dir(&d).unwrap();
            let key = InodeKey { dev: 0x42, ino };
            path_map.insert(key, d.to_string_lossy().into_owned());
            (d, key)
        };
        let (spool, spool_key) = watched("crontabs", 1);
        let (crond, crond_key) = watched("cron.d", 2);
        std::fs::write(spool.join("nn"), b"# old\n").unwrap();
        let old = key_for_path(&spool.join("nn")).unwrap();
        path_map.insert(old, spool.join("nn").to_string_lossy().into_owned());
        let child = |key: InodeKey, leaf: &[u8], op: FimOp| {
            let mut raw = fake_raw(key.dev, key.ino, op as u8);
            raw.child_name[..leaf.len()].copy_from_slice(leaf);
            raw
        };
        let as_cron = |mut fe: FimEvent| {
            fe.path = fe
                .path
                .replace(&*spool.to_string_lossy(), "/var/spool/cron/crontabs")
                .replace(&*crond.to_string_lossy(), "/etc/cron.d");
            Event::Fim(fe)
        };
        let run = |raw: FimDriftRaw, db: &mut FimDriftDb| -> Event {
            let mut out = Vec::new();
            process_drift(
                &raw,
                &path_map,
                None,
                db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                None,
                None,
                Some(&mut out),
            )
            .unwrap();
            match out.pop() {
                Some(Event::Fim(fe)) => as_cron(fe),
                other => panic!("expected one FIM event, got {other:?}"),
            }
        };
        let mut install = Vec::new();
        install.push(run(child(spool_key, b"tmp.B", FimOp::Created), &mut db));
        std::fs::write(spool.join("tmp.B"), b"* * * * * true\n").unwrap();
        retry_pending_enrollments(&path_map, None);
        let tmp = key_for_path(&spool.join("tmp.B")).unwrap();
        install.push(run(
            fake_raw(tmp.dev, tmp.ino, FimOp::Modified as u8),
            &mut db,
        ));
        install.push(run(child(spool_key, b"nn", FimOp::Renamed), &mut db));
        std::fs::rename(spool.join("tmp.B"), spool.join("nn")).unwrap();
        install.push(run(
            fake_raw(tmp.dev, tmp.ino, FimOp::Modified as u8),
            &mut db,
        ));
        install.push(run(
            fake_raw(spool_key.dev, spool_key.ino, FimOp::Modified as u8),
            &mut db,
        ));
        let rule = crate::fim::rules::NnLFim007CronDropInCreated::with_fresh_window();
        let fired = install
            .iter()
            .filter(|e| rule.evaluate(e).is_some())
            .count();
        assert_eq!(fired, 1, "one crontab install: {install:#?}");

        for early in [false, true] {
            let rule = crate::fim::rules::NnLFim007CronDropInCreated::with_fresh_window();
            let mut fired = Vec::new();
            for leaf in ["job-a", "job-b"] {
                let leaf = if early {
                    format!("{leaf}-early")
                } else {
                    leaf.to_string()
                };
                if !early {
                    std::fs::write(crond.join(&leaf), b"* * * * * root true\n").unwrap();
                }
                let e = run(child(crond_key, leaf.as_bytes(), FimOp::Created), &mut db);
                if let Some(v) = rule.evaluate(&e) {
                    fired.push(v.event_filename);
                }
            }
            assert_eq!(
                fired.len(),
                2,
                "two drop-ins (read early: {early}): {fired:?}"
            );
        }
    }

    // ─── BUG-012 (v2) — op-level FimOp::Opened handling ─────────────
    //
    // A read is NEVER an integrity drift. The drain drops every
    // `Opened` on a non-credential watched path (zero drift row, zero
    // event, hence zero "FIM DRIFT" WARN in main.rs), and forwards
    // `Opened` on a credential path SILENTLY to the rule engine (event
    // emitted, but NO drift row) so NN-L-FIM-011..017 keep their only
    // event source. The v1 4-path allowlist (FIM_OPENED_SUPPRESS_PATHS)
    // was replaced by this op-level rule.

    /// Build a (real on-disk file, InodeKey, registered path map)
    /// triple so process_drift can compute baseline without panicking.
    /// The on-disk path lives under tempdir; the `path_map` ALIAS
    /// registers it under the desired absolute path (e.g.
    /// "/etc/nsswitch.conf") so the op-level Opened logic sees the
    /// real watched path.
    fn make_watched_alias(
        dir: &TempDir,
        path_alias: &str,
    ) -> (std::path::PathBuf, InodeKey, InodePathMap) {
        let on_disk = dir.path().join("watched.bin");
        std::fs::write(&on_disk, b"unimportant content").unwrap();
        let meta = std::fs::metadata(&on_disk).unwrap();
        use std::os::unix::fs::MetadataExt;
        let key = InodeKey {
            dev: meta.dev(),
            ino: meta.ino(),
        };
        let map = InodePathMap::new();
        map.insert(key, path_alias.to_string());
        (on_disk, key, map)
    }

    /// BUG-012 (v2) #1 — the headline fix. `FimOp::Opened` on a
    /// non-credential watched path yields ZERO FIM drift: no
    /// `Event::Fim` (so main.rs never logs "FIM DRIFT"), and no row
    /// appended to `fim_drift.jsonl`. Parameterised over the exact VM
    /// boot-noise samples from the report plus the paths the v1
    /// 4-path allowlist used to cover (now subsumed by the op rule).
    #[test]
    fn bug012_v2_opened_on_noncred_watched_path_yields_zero_drift() {
        for path in &[
            // VM boot-noise samples (BUG-012 v2 report) — the 101 in
            // a 2-minute boot these were the shape of.
            "/etc/nsswitch.conf",
            "/etc/pam.d/common-auth",
            "/etc/group",
            "/usr/bin/dash",
            // Formerly the v1 FIM_OPENED_SUPPRESS_PATHS allowlist —
            // still dropped, now by the general op rule.
            "/etc/passwd",
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/login.defs",
        ] {
            let dir = TempDir::new().unwrap();
            let key = fresh_signing_key(&dir);
            let drift_path = dir.path().join("drift.jsonl");
            let mut drift_db = FimDriftDb::open(
                &drift_path,
                key,
                [0u8; 16],
                std::sync::Arc::new(crate::chainlog::NoProtection),
                crate::chainlog::RotationConfig::default(),
            )
            .unwrap();
            let (_on_disk, key_ino, path_map) = make_watched_alias(&dir, path);
            let classifier = DriftClassifier::new();
            let rate_limiter = DriftRateLimiter::new();
            let mut out: Vec<Event> = Vec::new();
            let raw = fake_raw(key_ino.dev, key_ino.ino, FimOp::Opened as u8);

            let emitted = process_drift(
                &raw,
                &path_map,
                None,
                &mut drift_db,
                &classifier,
                &rate_limiter,
                None,
                None,
                Some(&mut out),
            )
            .unwrap();

            assert!(!emitted, "{path}: Opened must yield zero drift");
            assert!(
                out.is_empty(),
                "{path}: no Event::Fim → main.rs logs no 'FIM DRIFT' WARN"
            );
            assert!(
                !drift_path.exists() || std::fs::read_to_string(&drift_path).unwrap().is_empty(),
                "{path}: read must NOT append to fim_drift.jsonl"
            );
        }
    }

    /// BUG-012 (v2) #2 — `FimOp::Opened` on a CREDENTIAL path
    /// (`~/.aws/credentials`, NN-L-FIM-011 surface) is forwarded
    /// SILENTLY: an `Event::Fim` is emitted (so the rule engine can
    /// evaluate it) but NO drift row is written (no "FIM DRIFT"
    /// noise). The end-to-end assertion: the very event the drain
    /// emits, fed to NN-L-FIM-011, STILL fires. This is the
    /// credential-theft-read coverage the literal "drop all Opened"
    /// reading would have silently destroyed.
    #[test]
    fn bug012_v2_opened_on_cred_path_forwards_to_rules_silently() {
        use crate::decision::Rule;
        use crate::fim::rules::NnLFim011AwsCredsRead;
        use nn_model::ResponseAction;

        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let (_on_disk, key_ino, path_map) = make_watched_alias(&dir, "/root/.aws/credentials");
        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let mut out: Vec<Event> = Vec::new();
        // fake_raw uses modifier_comm "dpkg" — NOT an AWS CLI, so the
        // NN-L-FIM-011 FP guard does not exempt it.
        let raw = fake_raw(key_ino.dev, key_ino.ino, FimOp::Opened as u8);

        let emitted = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &classifier,
            &rate_limiter,
            None,
            None,
            Some(&mut out),
        )
        .unwrap();

        assert!(emitted, "cred-path Opened MUST forward to the rule engine");
        // SILENT: forwarded but NOT recorded as drift.
        assert!(
            !drift_path.exists() || std::fs::read_to_string(&drift_path).unwrap().is_empty(),
            "cred-path read MUST NOT append to fim_drift.jsonl (no 'FIM DRIFT' noise)"
        );

        assert_eq!(out.len(), 1, "Event::Fim must be sent for cred-path read");
        let ev = out.remove(0);
        let fe = match &ev {
            Event::Fim(fe) => {
                assert_eq!(fe.path, "/root/.aws/credentials");
                assert_eq!(fe.op, FimOp::Opened);
                fe.clone()
            }
            other => panic!("expected Event::Fim, got {other:?}"),
        };
        // The forwarded event STILL reaches + fires NN-L-FIM-011.
        assert_eq!(fe.op, nn_model::telemetry::FimOp::Opened);
        let verdict = NnLFim011AwsCredsRead
            .evaluate(&ev)
            .expect("BUG-012 v2 coverage: NN-L-FIM-011 MUST still fire on the forwarded event");
        assert_eq!(verdict.rule_id, "NN-L-FIM-011_AwsCredsRead");
        assert_eq!(verdict.action, ResponseAction::KillProcess);
    }

    /// Lot 352 (the re-check of #561, N1): the read forwarded to the rules
    /// carries its reader's start, as the kernel's record says it, for the
    /// chains to tag the read with; a record without a start of its own
    /// carries its fork record's (a process that executed nothing since its
    /// fork), else none.
    #[test]
    fn a_forwarded_read_carries_its_reader_s_start() {
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let mut drift_db = FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let (_on_disk, key_ino, path_map) = make_watched_alias(&dir, "/root/.aws/credentials");
        let mut out: Vec<Event> = Vec::new();
        let mut raw = fake_raw(key_ino.dev, key_ino.ino, FimOp::Opened as u8);
        raw.modifier_start = 41_000;
        let emitted = process_drift(
            &raw,
            &path_map,
            None,
            &mut drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(emitted);
        match out.as_slice() {
            [Event::Fim(fe)] => assert_eq!(fe.modifier_start, 41_000),
            other => panic!("expected one Event::Fim, got {other:?}"),
        }
        let mut forked = fake_raw(key_ino.dev, key_ino.ino, FimOp::Modified as u8);
        assert_eq!(process_start(&forked), 0, "not said");
        (forked.fork_ppid, forked.fork_start) = (7, 33_000);
        assert_eq!(process_start(&forked), 33_000, "its fork record's");
        forked.modifier_start = 34_000;
        assert_eq!(process_start(&forked), 34_000, "its own first");
    }

    /// BUG-012 (v2) #3 — regression guard: a `Modified` on a critical
    /// path STILL drifts exactly as before. The read carve-out must
    /// not touch the integrity-changing ops FIM-001..009 depend on.
    #[test]
    fn bug012_v2_modify_on_critical_path_still_fires() {
        let dir = TempDir::new().unwrap();
        let key = fresh_signing_key(&dir);
        let drift_path = dir.path().join("drift.jsonl");
        let mut drift_db = FimDriftDb::open(
            &drift_path,
            key,
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap();
        let (on_disk, key_ino, path_map) = make_watched_alias(&dir, "/etc/passwd");
        // Mutate the file so a real-drift hash-diff is observed.
        std::fs::write(&on_disk, b"MUTATED content").unwrap();

        let classifier = DriftClassifier::new();
        let rate_limiter = DriftRateLimiter::new();
        let mut out: Vec<Event> = Vec::new();
        let stale_baseline = dummy_baseline("/etc/passwd", &"42".repeat(32));
        let raw = fake_raw(key_ino.dev, key_ino.ino, FimOp::Modified as u8);

        let emitted = process_drift(
            &raw,
            &path_map,
            Some(&stale_baseline),
            &mut drift_db,
            &classifier,
            &rate_limiter,
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(emitted, "Modified on /etc/passwd MUST still fire");
        match out.remove(0) {
            Event::Fim(fe) => {
                assert_eq!(fe.path, "/etc/passwd");
                assert_eq!(fe.op, FimOp::Modified);
            }
            other => panic!("expected Event::Fim, got {other:?}"),
        }
    }

    fn drift_db_in(dir: &TempDir) -> FimDriftDb {
        FimDriftDb::open(
            &dir.path().join("drift.jsonl"),
            fresh_signing_key(dir),
            [0u8; 16],
            std::sync::Arc::new(crate::chainlog::NoProtection),
            crate::chainlog::RotationConfig::default(),
        )
        .unwrap()
    }

    fn drift_rows(dir: &TempDir) -> Vec<serde_json::Value> {
        std::fs::read_to_string(dir.path().join("drift.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn content_baseline(path: &str) -> BaselineEntry {
        let row = compute_baseline(Path::new(path))
            .unwrap()
            .into_iter()
            .find(|d| !d.is_symlink)
            .unwrap();
        let mut b = dummy_baseline(path, &row.sha256);
        b.mode = row.mode;
        b.uid = row.uid;
        b.gid = row.gid;
        b.size_bytes = row.size_bytes;
        b
    }

    /// External audit NN-AUD-119 (FIMP-007): a path queued again is one
    /// entry, the queue stops at its cap (the rest counted), and putting
    /// entries back after a pass keeps the cap.
    #[test]
    fn pending_queues_are_deduplicated_and_capped() {
        let mut q: RetryQueue<String, Instant> = RetryQueue::new("test", PENDING_MAX);
        let t0 = Instant::now();
        for _ in 0..10_000 {
            assert!(q.push("/etc/cron.d/tmp.same".to_string(), t0));
        }
        assert_eq!(q.len(), 1, "one entry per path");
        for i in 0..10_000 {
            q.push(format!("/etc/cron.d/tmp.{i}"), t0);
        }
        assert_eq!(q.len(), PENDING_MAX, "capped where it grows");
        assert_eq!(q.dropped, 10_001 - PENDING_MAX as u64);
        let taken = q.take();
        assert!(q.is_empty());
        q.push("/etc/cron.d/new".to_string(), t0);
        q.put_back(taken);
        assert_eq!(q.len(), PENDING_MAX, "put back within the cap");

        // the drain's own queues: a child whose file is not there yet,
        // reported twice, waits once; a rename seen twice merges the
        // replacement the second one carries
        let dir = TempDir::new().unwrap();
        let mut db = drift_db_in(&dir);
        let watched_dir = dir.path().join("cron.d");
        std::fs::create_dir(&watched_dir).unwrap();
        let dir_key = InodeKey { dev: 0x77, ino: 70 };
        let path_map = InodePathMap::new();
        path_map.insert(dir_key, watched_dir.to_string_lossy().into_owned());
        let mut raw = fake_raw(dir_key.dev, dir_key.ino, FimOp::Created as u8);
        raw.child_name[..6].copy_from_slice(b"tmp.ab");
        for _ in 0..3 {
            process_drift(
                &raw,
                &path_map,
                None,
                &mut db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                None,
                None,
                None,
            )
            .unwrap();
        }
        assert_eq!(queues(&path_map, |q| q.enroll.len()), 1);
        let watched = dir.path().join("sshd_config");
        std::fs::write(&watched, b"x").unwrap();
        let key = key_for_path(&watched).unwrap();
        path_map.insert(key, watched.to_string_lossy().into_owned());
        let plain = fake_raw(key.dev, key.ino, FimOp::Renamed as u8);
        let mut over = plain;
        over.op_flags = FIM_RENAME_REPLACED;
        for r in [&plain, &over, &plain] {
            process_drift(
                r,
                &path_map,
                None,
                &mut db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                None,
                None,
                None,
            )
            .unwrap();
        }
        let renames = queues(&path_map, |q| q.rename.take());
        assert_eq!(renames.len(), 1, "one entry per inode");
        assert!(renames[&key].replaced.is_some(), "the replacement is kept");
        let _ = queues(&path_map, |q| q.enroll.take());
    }

    /// External audit NN-AUD-119 (FIMP-007): however many events a burst
    /// brings, the retry pass — one `stat` per waiting entry — runs at
    /// most once per RETRY_EVERY. It ran once per loop turn, and the loop
    /// turns after every event that emits.
    #[test]
    fn retry_pass_runs_at_most_every_5ms() {
        let dir = TempDir::new().unwrap();
        let path_map = InodePathMap::new();
        let t0 = Instant::now();
        queues(&path_map, |q| {
            for i in 0..100 {
                let gone = dir.path().join(format!("short-lived.{i}"));
                q.enroll.push(gone.to_string_lossy().into_owned(), t0);
            }
        });
        let mut pacer = Pacer::new(RETRY_EVERY);
        let mut examined = 0;
        let mut turn = |now: Instant, examined: &mut usize| {
            if pacer.due(now) {
                *examined += retry_pending_enrollments(&path_map, None).examined;
            }
        };
        // 10 000 events within one millisecond: one pass
        for i in 0..10_000u32 {
            turn(t0 + Duration::from_nanos(u64::from(i) * 100), &mut examined);
        }
        assert_eq!(
            examined, 100,
            "one pass over the 100 entries, not one per event"
        );
        // the next one is due RETRY_EVERY after the first
        turn(t0 + RETRY_EVERY - Duration::from_micros(1), &mut examined);
        assert_eq!(examined, 100);
        turn(t0 + RETRY_EVERY, &mut examined);
        assert_eq!(examined, 200);
        let _ = queues(&path_map, |q| q.enroll.take());
    }

    /// External audit NN-AUD-120 (FIMP-008): with the kernel map full,
    /// room is made by evicting the oldest runtime children — never a
    /// configured path, a symlink hop or a decoy — and a watch that cannot
    /// be placed is refused (reported), not silently dropped.
    #[test]
    fn configured_and_decoy_entries_are_never_evicted() {
        let key = |i: u64| InodeKey { dev: 9, ino: i };
        let path_map = InodePathMap::with_child_cap(4);
        let wp = parking_lot::Mutex::new(WatchedPathsHandle::fake(8));
        let protected = [
            (1, WatchClass::Configured),
            (2, WatchClass::Configured),
            (3, WatchClass::Configured),
            (4, WatchClass::ChainHop),
            (5, WatchClass::Decoy),
        ];
        for (i, class) in protected {
            assert!(watch_inode(
                key(i),
                &format!("/p/{i}"),
                class,
                &path_map,
                Some(&wp)
            ));
        }
        for i in 100..120 {
            assert!(
                watch_inode(
                    key(i),
                    &format!("/d/{i}"),
                    WatchClass::RuntimeChild,
                    &path_map,
                    Some(&wp)
                ),
                "a new child makes room for itself"
            );
        }
        for (i, _) in protected {
            assert!(path_map.lookup(&key(i)).is_some() && wp.lock().holds(&key(i)));
        }
        // the 3 newest children hold the 3 free slots
        assert_eq!(path_map.child_count(), 3);
        assert!((117..120).all(|i| wp.lock().holds(&key(i))));
        assert!(!wp.lock().holds(&key(116)) && path_map.lookup(&key(116)).is_none());
        // a decoy deployed now evicts a child, not a configured path
        assert!(watch_inode(
            key(6),
            "/p/decoy2",
            WatchClass::Decoy,
            &path_map,
            Some(&wp)
        ));
        assert!(!wp.lock().holds(&key(117)), "the oldest child made room");
        // only protected entries left once the children are gone: refused
        assert!(watch_inode(
            key(7),
            "/p/7",
            WatchClass::Configured,
            &path_map,
            Some(&wp)
        ));
        assert!(watch_inode(
            key(8),
            "/p/8",
            WatchClass::Configured,
            &path_map,
            Some(&wp)
        ));
        assert_eq!(path_map.child_count(), 0);
        let refused_before = WATCH_PRESSURE.lock().refused;
        assert!(!watch_inode(
            key(9),
            "/p/decoy3",
            WatchClass::Decoy,
            &path_map,
            Some(&wp)
        ));
        assert!(WATCH_PRESSURE.lock().refused > refused_before, "counted");
        for (i, _) in protected {
            assert!(wp.lock().holds(&key(i)), "never evicted");
        }
        // a refused child is not kept as if it were watched
        assert!(!watch_inode(
            key(200),
            "/d/200",
            WatchClass::RuntimeChild,
            &path_map,
            Some(&wp)
        ));
        assert!(path_map.lookup(&key(200)).is_none());
        // a child never takes over an inode a configured path holds
        let _ = path_map.insert_as(key(1), "/d/x".into(), WatchClass::RuntimeChild);
        assert_eq!(path_map.lookup(&key(1)).as_deref(), Some("/p/1"));
        assert_eq!(path_map.class_of(&key(1)), Some(WatchClass::Configured));
    }

    /// External audit NN-AUD-120 (FIMP-008): runtime children are held
    /// within their cap, oldest out first (out of the kernel map too), and
    /// the periodic sweep drops those whose file is gone — a Deleted event
    /// lost in the ring left them watched for good.
    #[test]
    fn runtime_children_are_capped_and_gcd() {
        let dir = TempDir::new().unwrap();
        let path_map = InodePathMap::with_child_cap(4);
        let wp = parking_lot::Mutex::new(WatchedPathsHandle::fake(64));
        let conf = dir.path().join("sshd_config");
        std::fs::write(&conf, b"x").unwrap();
        assert!(enroll_path(
            &conf.to_string_lossy(),
            WatchClass::Configured,
            &path_map,
            Some(&wp)
        ));
        let mut kids = Vec::new();
        for i in 0..6 {
            let f = dir.path().join(format!("drop.{i}"));
            std::fs::write(&f, b"payload").unwrap();
            assert!(enroll_path(
                &f.to_string_lossy(),
                WatchClass::RuntimeChild,
                &path_map,
                Some(&wp)
            ));
            kids.push(key_for_path(&f).unwrap());
        }
        assert_eq!(path_map.child_count(), 4);
        for k in &kids[..2] {
            assert!(
                path_map.lookup(k).is_none() && !wp.lock().holds(k),
                "oldest out"
            );
        }
        for k in &kids[2..] {
            assert!(path_map.lookup(k).is_some() && wp.lock().holds(k));
        }
        std::fs::remove_file(dir.path().join("drop.2")).unwrap();
        std::fs::remove_file(dir.path().join("drop.3")).unwrap();
        std::fs::remove_file(&conf).unwrap();
        assert_eq!(gc_runtime_children(&path_map, Some(&wp)), 2);
        assert_eq!(path_map.child_count(), 2);
        assert!(!wp.lock().holds(&kids[2]) && !wp.lock().holds(&kids[3]));
        assert!(wp.lock().holds(&kids[4]) && wp.lock().holds(&kids[5]));
        // the sweep is for runtime children only
        assert!(
            path_map
                .lookup(&key_for_path(dir.path()).unwrap())
                .is_none()
        );
        assert_eq!(path_map.len(), 3, "the configured path stays");
    }

    /// External audit NN-AUD-120 (FIMP-008): a full watch set is an ERROR
    /// at most once a minute and a signed record at most once an hour, each
    /// with the totals since boot.
    #[test]
    fn full_map_is_attested_once_per_hour() {
        let mut p = WatchPressure::new();
        let t0 = Instant::now();
        assert_eq!(p.note(1, 0, t0), (true, true), "the first one says so");
        assert_eq!(p.note(1, 0, t0 + Duration::from_secs(30)), (false, false));
        assert_eq!(p.note(0, 1, t0 + Duration::from_secs(61)), (true, false));
        for m in 2..60 {
            let (_, attest) = p.note(1, 0, t0 + Duration::from_secs(m * 60));
            assert!(!attest, "minute {m}");
        }
        assert_eq!(p.note(0, 1, t0 + Duration::from_secs(3600)), (true, true));
        assert_eq!((p.evicted, p.refused), (60, 2), "totals since boot");
        // the signed record names the condition and carries the counts
        let draft = watch_map_full_draft(60, 2, 4096, 4096);
        assert_eq!(draft.op, crate::self_integrity::AUDIT_OP);
        assert_eq!(draft.extra["kind"], "subsystem_degraded");
        assert_eq!(draft.extra["reason"], "fim_watch_map_full");
        assert_eq!(draft.extra["evicted"], 60);
        assert_eq!(draft.extra["refused"], 2);
        assert!(
            draft.extra["detail"]
                .as_str()
                .unwrap()
                .starts_with("fim_watch_map_full")
        );
    }

    /// A regular, readable file a Critical rule guards (a system binary).
    /// Ubuntu 26.04's coreutils (uutils, one multicall binary) make `env`
    /// and `true` symlinks; `bash` is a regular file on every distro.
    fn critical_system_file() -> String {
        [
            "/usr/bin/env",
            "/usr/bin/true",
            "/bin/true",
            "/usr/bin/bash",
            "/bin/bash",
        ]
        .iter()
        .find(|p| {
            crate::fim::rules::is_critical_rule_path(p)
                && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
        })
        .expect("a system binary to read")
        .to_string()
    }

    /// External audit NN-AUD-121 (FIMP-009): a write on a critical path
    /// whose re-hash finds the baseline content — the shape of a change
    /// undone before the drain looked — leaves a flagged row, not nothing;
    /// still no verdict.
    #[test]
    fn unchanged_hash_on_a_critical_path_is_still_recorded() {
        let dir = TempDir::new().unwrap();
        let mut db = drift_db_in(&dir);
        let path = critical_system_file();
        let baseline = content_baseline(&path);
        let key = InodeKey { dev: 0x51, ino: 5 };
        let path_map = InodePathMap::new();
        path_map.insert(key, path.clone());
        let mut out = Vec::new();
        for op in [FimOp::Modified, FimOp::Modified, FimOp::Created] {
            let emitted = process_drift(
                &fake_raw(key.dev, key.ino, op as u8),
                &path_map,
                Some(&baseline),
                &mut db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                None,
                None,
                Some(&mut out),
            )
            .unwrap();
            assert!(!emitted, "no verdict on content that matches");
        }
        assert!(out.is_empty());
        let rows = drift_rows(&dir);
        assert_eq!(rows.len(), 3, "one row per write");
        for row in &rows {
            assert_eq!(row["path"], path.as_str());
            assert_eq!(row["skip_reason"], CONTENT_RESTORED);
            assert_eq!(row["decision_engine_skipped"], true);
            assert_eq!(row["new_sha256"], row["baseline_sha256"]);
        }
    }

    /// External audit NN-AUD-121 (FIMP-009): elsewhere a write that leaves
    /// the content as baselined (a `touch`) stays the no-op it was.
    #[test]
    fn touch_on_a_non_critical_path_is_still_suppressed() {
        let dir = TempDir::new().unwrap();
        let mut db = drift_db_in(&dir);
        let f = dir.path().join("hosts.allow");
        std::fs::write(&f, b"sshd: 10.0.0.0/8\n").unwrap();
        let path = f.to_string_lossy().into_owned();
        assert!(!crate::fim::rules::is_critical_rule_path(&path));
        let key = key_for_path(&f).unwrap();
        let path_map = InodePathMap::new();
        path_map.insert(key, path.clone());
        let emitted = process_drift(
            &fake_raw(key.dev, key.ino, FimOp::Modified as u8),
            &path_map,
            Some(&content_baseline(&path)),
            &mut db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(!emitted);
        assert!(drift_rows(&dir).is_empty(), "no row for a touch");
    }

    /// External audit NN-AUD-122 (FIMP-010): an in-place edit of the file
    /// behind a watched symlink (`python3` -> `python3.12`) is drift of the
    /// watched path, compared with its content row. Only the link's inode
    /// was watched, so the edit produced no event at all.
    #[test]
    fn an_edit_of_the_target_behind_a_watched_link_is_drift_of_the_link() {
        let dir = TempDir::new().unwrap();
        let mut db = drift_db_in(&dir);
        let target = dir.path().join("python3.12");
        std::fs::write(&target, b"ELF 3.12").unwrap();
        let link = dir.path().join("python3");
        std::os::unix::fs::symlink("python3.12", &link).unwrap();
        let link_s = link.to_string_lossy().into_owned();
        let path_map = InodePathMap::new();
        let wp = parking_lot::Mutex::new(WatchedPathsHandle::fake(64));
        assert!(enroll_path(
            &link_s,
            WatchClass::Configured,
            &path_map,
            Some(&wp)
        ));
        let tkey = key_for_path(&target).unwrap();
        assert!(wp.lock().holds(&tkey), "the target is watched");
        assert_eq!(path_map.lookup(&tkey).as_deref(), Some(link_s.as_str()));
        assert_eq!(path_map.class_of(&tkey), Some(WatchClass::ChainHop));
        let baseline = content_baseline(&link_s);
        // append a byte in place
        use std::io::Write;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&target)
            .unwrap()
            .write_all(b"X")
            .unwrap();
        let mut out = Vec::new();
        let emitted = process_drift(
            &fake_raw(tkey.dev, tkey.ino, FimOp::Modified as u8),
            &path_map,
            Some(&baseline),
            &mut db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            Some(&wp),
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(emitted);
        let Event::Fim(fe) = &out[0] else {
            panic!("{out:?}")
        };
        assert_eq!(fe.path, link_s);
        assert_eq!(fe.op, FimOp::Modified);
        assert_eq!(fe.new_sha256, Some(Sha256::digest(b"ELF 3.12X").into()));
    }

    /// External audit NN-AUD-122 (FIMP-010): a link in the middle of the
    /// chain re-pointed (`ln -sfn` over `/etc/alternatives/nc`) is drift of
    /// the watched path once it has landed, attributed to the writer; the
    /// new chain is watched and the old link no longer is. A target removed
    /// and put back is watched again when it is back.
    #[test]
    fn a_repointed_link_in_the_chain_is_drift_of_the_watched_path() {
        let dir = TempDir::new().unwrap();
        let mut db = drift_db_in(&dir);
        let d = dir.path();
        std::fs::create_dir(d.join("alternatives")).unwrap();
        std::fs::write(d.join("nc.openbsd"), b"netcat").unwrap();
        std::fs::write(d.join("evil"), b"a backdoor").unwrap();
        std::os::unix::fs::symlink(d.join("nc.openbsd"), d.join("alternatives/nc")).unwrap();
        std::os::unix::fs::symlink(d.join("alternatives/nc"), d.join("nc")).unwrap();
        let nc = d.join("nc").to_string_lossy().into_owned();
        let path_map = InodePathMap::new();
        let wp = parking_lot::Mutex::new(WatchedPathsHandle::fake(64));
        assert!(enroll_path(
            &nc,
            WatchClass::Configured,
            &path_map,
            Some(&wp)
        ));
        let baseline = content_baseline(&nc);
        let old_alt = key_for_path(&d.join("alternatives/nc")).unwrap();
        let old_target = key_for_path(&d.join("nc.openbsd")).unwrap();
        assert_eq!(path_map.chain(&nc), vec![old_alt, old_target]);

        // ln -sfn: a new link renamed over the old one; the hook fires
        // before the rename lands
        let mut raw = fake_raw(old_alt.dev, old_alt.ino, FimOp::Renamed as u8);
        raw.op_flags = FIM_RENAME_REPLACED;
        raw.modifier_pid = 4343;
        raw.modifier_comm = *b"ln\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let run = |raw: &FimDriftRaw, db: &mut FimDriftDb, out: &mut Vec<Event>| {
            process_drift(
                raw,
                &path_map,
                Some(&baseline),
                db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                Some(&wp),
                None,
                Some(out),
            )
            .unwrap()
        };
        let mut out = Vec::new();
        assert!(!run(&raw, &mut db, &mut out), "checked once it has landed");
        assert!(
            retry_pending_enrollments(&path_map, Some(&wp)).waiting,
            "not landed yet"
        );
        assert!(replacement_raws(&path_map).is_empty());
        std::os::unix::fs::symlink(d.join("evil"), d.join("alternatives/nc.tmp")).unwrap();
        std::fs::rename(d.join("alternatives/nc.tmp"), d.join("alternatives/nc")).unwrap();
        retry_pending_enrollments(&path_map, Some(&wp));
        let new_alt = key_for_path(&d.join("alternatives/nc")).unwrap();
        let evil = key_for_path(&d.join("evil")).unwrap();
        assert_eq!(path_map.chain(&nc), vec![new_alt, evil], "the new chain");
        assert!(wp.lock().holds(&new_alt) && wp.lock().holds(&evil));
        assert!(!wp.lock().holds(&old_alt) && path_map.lookup(&old_alt).is_none());
        assert!(
            !wp.lock().holds(&old_target),
            "nc.openbsd is no longer behind it"
        );
        let checks = replacement_raws(&path_map);
        assert_eq!(checks.len(), 1);
        assert!(run(&checks[0], &mut db, &mut out));
        let Event::Fim(fe) = &out[0] else {
            panic!("{out:?}")
        };
        assert_eq!((fe.path.as_str(), fe.op), (nc.as_str(), FimOp::Modified));
        assert_eq!((fe.modifier_pid, fe.modifier_comm.as_str()), (4343, "ln"));
        assert_eq!(fe.new_sha256, Some(Sha256::digest(b"a backdoor").into()));

        // the target removed: drift (nothing is reachable), and watched
        // again once it is back
        std::fs::remove_file(d.join("evil")).unwrap();
        assert!(!run(
            &fake_raw(evil.dev, evil.ino, FimOp::Deleted as u8),
            &mut db,
            &mut out
        ));
        retry_pending_enrollments(&path_map, Some(&wp));
        assert_eq!(path_map.chain(&nc), vec![new_alt]);
        assert!(awaiting_returns(&path_map), "waits for the target");
        std::fs::write(d.join("evil"), b"back").unwrap();
        let back = repaired_chains(&path_map, Some(&wp));
        assert_eq!(back, vec![key_for_path(&d.join("nc")).unwrap()]);
        let evil = key_for_path(&d.join("evil")).unwrap();
        assert!(wp.lock().holds(&evil));
        assert!(!awaiting_returns(&path_map));
        let _ = replacement_raws(&path_map);

        // the watched link itself removed: the chain behind it goes too,
        // and comes back with it
        let own = key_for_path(&d.join("nc")).unwrap();
        std::fs::remove_file(d.join("nc")).unwrap();
        run(
            &fake_raw(own.dev, own.ino, FimOp::Deleted as u8),
            &mut db,
            &mut out,
        );
        assert!(path_map.chain(&nc).is_empty());
        assert!(!wp.lock().holds(&evil) && !wp.lock().holds(&new_alt));
        std::os::unix::fs::symlink(d.join("alternatives/nc"), d.join("nc")).unwrap();
        assert!(enroll_path(
            &nc,
            WatchClass::Configured,
            &path_map,
            Some(&wp)
        ));
        assert_eq!(path_map.chain(&nc), vec![new_alt, evil]);
    }

    /// External audit NN-AUD-122 (FIMP-010): two watched links through one
    /// target (`iptables`, `ip6tables` -> `xtables-nft-multi`): one
    /// re-pointed away leaves the target watched for the other.
    #[test]
    fn a_target_shared_by_two_watched_links_stays_watched() {
        let dir = TempDir::new().unwrap();
        let d = dir.path();
        std::fs::write(d.join("xtables-nft-multi"), b"ELF").unwrap();
        std::fs::write(d.join("other"), b"ELF2").unwrap();
        std::os::unix::fs::symlink(d.join("xtables-nft-multi"), d.join("iptables")).unwrap();
        std::os::unix::fs::symlink(d.join("xtables-nft-multi"), d.join("ip6tables")).unwrap();
        let path_map = InodePathMap::new();
        let wp = parking_lot::Mutex::new(WatchedPathsHandle::fake(64));
        for l in ["iptables", "ip6tables"] {
            assert!(enroll_path(
                &d.join(l).to_string_lossy(),
                WatchClass::Configured,
                &path_map,
                Some(&wp)
            ));
        }
        let shared = key_for_path(&d.join("xtables-nft-multi")).unwrap();
        std::fs::remove_file(d.join("ip6tables")).unwrap();
        std::os::unix::fs::symlink(d.join("other"), d.join("ip6tables")).unwrap();
        enroll_chain(&d.join("ip6tables").to_string_lossy(), &path_map, Some(&wp));
        assert!(wp.lock().holds(&shared), "still behind iptables");
        assert_eq!(
            path_map.lookup(&shared).as_deref(),
            Some(d.join("iptables").to_string_lossy().as_ref())
        );
    }

    /// External audit NN-AUD-120 (FIMP-008): a file renamed within a
    /// watched directory (`tmp.X` to its final name) is enrolled under the
    /// new name by the directory's event; settling the rename of the old
    /// name afterwards used to drop the inode, so the file's later in-place
    /// edits went unseen.
    #[test]
    fn a_child_renamed_within_a_watched_directory_stays_watched() {
        let dir = TempDir::new().unwrap();
        let mut db = drift_db_in(&dir);
        let watched_dir = dir.path().join("system");
        std::fs::create_dir(&watched_dir).unwrap();
        let dir_key = InodeKey { dev: 0x88, ino: 8 };
        let path_map = InodePathMap::new();
        path_map.insert(dir_key, watched_dir.to_string_lossy().into_owned());
        let created = |leaf: &[u8], op: FimOp| {
            let mut raw = fake_raw(dir_key.dev, dir_key.ino, op as u8);
            raw.child_name[..leaf.len()].copy_from_slice(leaf);
            raw
        };
        let run = |raw: &FimDriftRaw, db: &mut FimDriftDb| {
            process_drift(
                raw,
                &path_map,
                None,
                db,
                &DriftClassifier::new(),
                &DriftRateLimiter::new(),
                None,
                None,
                None,
            )
            .unwrap()
        };
        std::fs::write(watched_dir.join("tmp.X"), b"[Service]\n").unwrap();
        run(&created(b"tmp.X", FimOp::Created), &mut db);
        let key = key_for_path(&watched_dir.join("tmp.X")).unwrap();
        assert_eq!(path_map.class_of(&key), Some(WatchClass::RuntimeChild));
        // the rename of the watched child, seen before it lands
        run(&fake_raw(key.dev, key.ino, FimOp::Renamed as u8), &mut db);
        std::fs::rename(watched_dir.join("tmp.X"), watched_dir.join("evil.service")).unwrap();
        // the directory's event for the new name, then the retry
        run(&created(b"evil.service", FimOp::Renamed), &mut db);
        retry_pending_enrollments(&path_map, None);
        assert_eq!(
            path_map.lookup(&key).as_deref(),
            Some(watched_dir.join("evil.service").to_string_lossy().as_ref()),
            "still watched under its new name"
        );
    }

    /// Lab PR 225: the rename of a watched file, as `process_drift` turns
    /// it into the event NN-L-FIM-010 reads. `leaf`: the new name the
    /// kernel carried (`FIM_RENAME_DEST_LEAF`), or `None` for the wire shape
    /// of the starting tree (the destination directory's key only).
    fn renamed_watched_file(leaf: Option<&[u8]>) -> (TempDir, Vec<Event>) {
        let dir = TempDir::new().unwrap();
        let drift_db = parking_lot::Mutex::new(
            FimDriftDb::open(
                &dir.path().join("drift.jsonl"),
                fresh_signing_key(&dir),
                [0u8; 16],
                std::sync::Arc::new(crate::chainlog::NoProtection),
                crate::chainlog::RotationConfig::default(),
            )
            .unwrap(),
        );
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        let x = data.join("x");
        std::fs::write(&x, b"quarterly report").unwrap();
        let file_key = key_for_path(&x).unwrap();
        let dir_key = key_for_path(&data).unwrap();
        // The file is watched (fim-paths.local), its directory is not.
        let path_map = InodePathMap::new();
        path_map.insert(file_key, x.to_string_lossy().into_owned());
        // The rename has landed when the drain reads the record.
        std::fs::rename(&x, data.join("x.locked")).unwrap();
        let mut raw = fake_raw(file_key.dev, file_key.ino, FimOp::Renamed as u8);
        raw.dest_dev = dir_key.dev;
        raw.dest_ino = dir_key.ino;
        raw.modifier_pid = 4343;
        if let Some(leaf) = leaf {
            raw.op_flags = FIM_RENAME_DEST_LEAF;
            raw.child_name[..leaf.len()].copy_from_slice(leaf);
        }
        let mut out = Vec::new();
        process_drift(
            &raw,
            &path_map,
            None,
            &mut &drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        (dir, out)
    }

    fn fim010_fires(out: &[Event]) -> bool {
        fim010_verdict(out).is_some_and(|a| a == nn_model::ResponseAction::KillProcessTree)
    }

    /// NN-L-FIM-010's action on the first event it fires on.
    fn fim010_verdict(out: &[Event]) -> Option<nn_model::ResponseAction> {
        use crate::decision::Rule as _;
        out.iter().find_map(|e| {
            crate::fim::rules::NnLFim010RansomwareExtensionRename::default()
                .evaluate(e)
                .map(|v| v.action)
        })
    }

    /// Lab PR 225: `x → x.locked` of a watched file. The event named the
    /// destination DIRECTORY as `dest_path`, so NN-L-FIM-010 never matched
    /// `.locked`. Fails on the starting tree.
    #[test]
    fn fim010_rename_destination_is_the_new_file_not_its_directory() {
        let (dir, out) = renamed_watched_file(None);
        let want = dir.path().join("data/x.locked");
        let fe = match &out[..] {
            [Event::Fim(fe)] => fe,
            other => panic!("{other:?}"),
        };
        assert_eq!(fe.op, FimOp::Renamed);
        assert_eq!(fe.dest_path.as_deref(), Some(want.to_str().unwrap()));
        assert!(fim010_fires(&out), "x → x.locked must fire NN-L-FIM-010");
        use crate::decision::Rule as _;
        let v = crate::fim::rules::NnLFim010RansomwareExtensionRename::default()
            .evaluate(&Event::Fim(FimEvent {
                timestamp_ns: fe.timestamp_ns + 10_000_000_000,
                ..fe.clone()
            }))
            .unwrap();
        assert!(v.reasoning.contains("x.locked"), "{}", v.reasoning);
    }

    /// Lab PR 225: the new leaf as the kernel carries it. It is the
    /// renamed file's own new name, not a file moved into a watched
    /// directory: no child reconstruction against the file's path.
    #[test]
    fn fim010_kernel_carried_leaf_names_the_destination() {
        let (dir, out) = renamed_watched_file(Some(b"x.locked"));
        let want = dir.path().join("data/x.locked");
        let fe = match &out[..] {
            [Event::Fim(fe)] => fe,
            other => panic!("{other:?}"),
        };
        assert_eq!(fe.op, FimOp::Renamed, "not normalised to a Created");
        assert_eq!(fe.path, dir.path().join("data/x").to_string_lossy());
        assert_eq!(fe.dest_path.as_deref(), Some(want.to_str().unwrap()));
        assert!(fim010_fires(&out));
    }

    /// Lab PR 225: the rename inside a watched data directory reaches the
    /// rules as the directory's `Created` of the new name (`moved_in`).
    /// NN-L-FIM-010 looked at `Renamed` only. Fails on the starting tree.
    /// The match is new: its kill is held behind the per-rule policy (off
    /// by default), the Critical record kept.
    #[test]
    fn fim010_rename_into_a_watched_directory_fires() {
        let dir = TempDir::new().unwrap();
        let drift_db = parking_lot::Mutex::new(
            FimDriftDb::open(
                &dir.path().join("drift.jsonl"),
                fresh_signing_key(&dir),
                [0u8; 16],
                std::sync::Arc::new(crate::chainlog::NoProtection),
                crate::chainlog::RotationConfig::default(),
            )
            .unwrap(),
        );
        let data = dir.path().join("vm-images");
        std::fs::create_dir(&data).unwrap();
        std::fs::write(data.join("disk.qcow2.locked"), b"ciphertext").unwrap();
        let dir_key = key_for_path(&data).unwrap();
        let path_map = InodePathMap::new();
        path_map.insert(dir_key, data.to_string_lossy().into_owned());
        let mut raw = fake_raw(dir_key.dev, dir_key.ino, FimOp::Renamed as u8);
        raw.modifier_pid = 4444;
        let leaf = b"disk.qcow2.locked";
        raw.child_name[..leaf.len()].copy_from_slice(leaf);
        let mut out = Vec::new();
        process_drift(
            &raw,
            &path_map,
            None,
            &mut &drift_db,
            &DriftClassifier::new(),
            &DriftRateLimiter::new(),
            None,
            None,
            Some(&mut out),
        )
        .unwrap();
        assert!(
            matches!(&out[..], [Event::Fim(fe)] if fe.op == FimOp::Created && fe.moved_in),
            "{out:?}"
        );
        assert_eq!(fim010_verdict(&out), Some(nn_model::ResponseAction::Log));
    }

    /// Lot 347 (named, the alpha's false positives: Ubuntu 24.04's
    /// shutdown record): a write of wtmp by the host's packaged
    /// `systemd-update-utmp` (its image's device and inode) placed in its
    /// unit's own cgroup is kept as that unit's write — whatever the
    /// lineage holds when it is judged. A copy of the binary, the binary in
    /// a session's scope or another unit, another file, another operation,
    /// a writer gone: nothing kept.
    #[test]
    fn a_login_record_written_by_the_packaged_utmp_unit_is_kept_as_its_write() {
        use nn_core::fim::unit_writers::unit_of;
        use std::os::unix::fs::symlink;
        let t = TempDir::new().unwrap();
        let (root, proc) = (t.path().join("root"), t.path().join("proc"));
        let put = |path: &str, body: &[u8]| {
            let f = root.join(path.trim_start_matches('/'));
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, body).unwrap();
            f
        };
        let utmp = put("/usr/lib/systemd/systemd-update-utmp", b"utmp image, 347");
        let copy = put("/tmp/systemd-update-utmp", b"utmp image, 347");
        let unit = "0::/system.slice/systemd-update-utmp.service\n";
        // (started at boot: the review of #556, F6 reads the start)
        let process = |pid: u32, image: &Path, cgroup: &str| {
            let d = proc.join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            symlink(image, d.join("exe")).unwrap();
            std::fs::write(d.join("cgroup"), cgroup).unwrap();
            std::fs::write(d.join("stat"), stat_started(pid, 0)).unwrap();
        };
        let write = |pid: u32, path: &str, op: FimOp| FimEvent {
            timestamp_ns: 347,
            path: path.into(),
            op,
            new_sha256: None,
            baseline_sha256: None,
            new_size: Some(4096),
            baseline_size: Some(3712),
            modifier_exe: None,
            modifier_pid: pid,
            modifier_uid: 0,
            modifier_comm: "systemd-update-".into(),
            dest_path: None,
            child_truncated: false,
            wide_coverage: false,
            owner_uid: None,
            reader_dac_capable: false,
            capability: None,
            attrs: None,
            file_key: None,
            is_dir: false,
            moved_in: false,
            appends_only: false,
            one_writer: false,
            truncated_by_another: false,
            unchanged_since_read: false,
            renamed_away: false,
            modifier_start: 0,
        };
        let read = |fe: &FimEvent| {
            read_login_unit_writer(fe, 0, &proc, &root);
            unit_of(fe)
        };
        process(34_700, &utmp, unit);
        assert_eq!(
            read(&write(34_700, "/var/log/wtmp", FimOp::Modified)),
            Some("systemd-update-utmp.service")
        );
        process(
            34_701,
            &utmp,
            "0::/system.slice/systemd-update-utmp-runlevel.service\n",
        );
        assert_eq!(
            read(&write(34_701, "/var/log/btmp", FimOp::Modified)),
            Some("systemd-update-utmp-runlevel.service")
        );
        // CONTROLS
        process(34_702, &copy, unit);
        assert_eq!(
            read(&write(34_702, "/var/log/wtmp", FimOp::Modified)),
            None,
            "a copy"
        );
        process(
            34_703,
            &utmp,
            "0::/user.slice/user-1000.slice/session-3.scope\n",
        );
        assert_eq!(
            read(&write(34_703, "/var/log/wtmp", FimOp::Modified)),
            None,
            "a session's"
        );
        process(34_704, &utmp, "0::/system.slice/cron.service\n");
        assert_eq!(
            read(&write(34_704, "/var/log/wtmp", FimOp::Modified)),
            None,
            "another unit"
        );
        assert_eq!(
            read(&write(34_700, "/var/log/syslog", FimOp::Modified)),
            None,
            "another file"
        );
        let mut renamed = write(34_700, "/var/log/wtmp", FimOp::Renamed);
        renamed.timestamp_ns = 348;
        assert_eq!(read(&renamed), None, "another operation");
        assert_eq!(
            read(&write(34_799, "/var/log/wtmp", FimOp::Modified)),
            None,
            "gone"
        );
    }

    /// Lot 373 (named, the rc7 soak: Debian 12's shutdown record of
    /// `systemd-update-utmp`, NN-L-FIM-019 High with a `would have:
    /// KillProcess` — the writer had exited before lot 347's `/proc` read):
    /// a login record's write is judged on what the KERNEL recorded at the
    /// write — the writer's image, its cgroup, root, the file's only writer
    /// — with no `/proc` entry left to read. Kept: the packaged binary in
    /// the unit's cgroup, or in a cgroup removed since (the oneshot's
    /// `ExecStop=` at the shutdown). Not kept (High as before): a copy, the
    /// binary in a session's scope or another unit still there, not root,
    /// another writer folded in, no identity recorded, a cgroup not read.
    #[test]
    fn a_shutdown_record_of_the_packaged_utmp_is_kept_by_the_kernel_s_facts() {
        use crate::decision::Rule;
        use nn_core::fim::unit_writers::{UTMP_RECORD_LEN, unit_of};
        use std::os::unix::fs::MetadataExt;
        let t = TempDir::new().unwrap();
        let (root, cg) = (t.path().join("root"), t.path().join("cgroup"));
        let put = |path: &str, body: &[u8]| {
            let f = root.join(path.trim_start_matches('/'));
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, body).unwrap();
            f
        };
        let utmp = put("/usr/lib/systemd/systemd-update-utmp", b"utmp image, 373");
        let copy = put("/tmp/systemd-update-utmp", b"utmp image, 373");
        // the fixture's files are this test's own (the host's are root's)
        let owner = std::fs::metadata(&utmp).unwrap().uid();
        let id_of = |f: &Path| {
            let m = std::fs::metadata(f).unwrap();
            (crate::fim::attach::stat_dev_to_kernel_dev(m.dev()), m.ino())
        };
        std::fs::create_dir_all(&cg).unwrap();
        std::fs::write(cg.join("cgroup.controllers"), b"cpu memory pids\n").unwrap();
        let mkcg = |rel: &str| {
            let d = cg.join(rel);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::metadata(&d).unwrap().ino()
        };
        let unit_cg = mkcg("system.slice/systemd-update-utmp.service");
        let session = mkcg("user.slice/user-0.slice/session-3.scope");
        let cron = mkcg("system.slice/cron.service");
        let removed = mkcg("system.slice/gone.service");
        std::fs::remove_dir(cg.join("system.slice/gone.service")).unwrap();
        let mut n = 0u64;
        let mut judge = |image: (u64, u64), cgroup: u64, uid: u32, flags: u8| {
            n += 1;
            let mut raw = fake_raw(1, 2, FimOp::Modified as u8);
            (raw.modifier_pid, raw.modifier_uid, raw.op_flags) = (37_300, uid, flags);
            (raw.writer_exe_dev, raw.writer_exe_ino, raw.writer_cgroup) =
                (image.0, image.1, cgroup);
            let fe = FimEvent {
                timestamp_ns: 373_000 + n,
                path: "/var/log/wtmp".into(),
                op: FimOp::Modified,
                new_sha256: None,
                baseline_sha256: None,
                new_size: Some(3712 + UTMP_RECORD_LEN),
                baseline_size: Some(3712),
                modifier_exe: None,
                modifier_pid: 37_300,
                modifier_uid: uid,
                modifier_comm: "systemd-update-".into(),
                dest_path: None,
                child_truncated: false,
                wide_coverage: false,
                owner_uid: None,
                reader_dac_capable: false,
                capability: None,
                attrs: None,
                file_key: None,
                is_dir: false,
                moved_in: false,
                appends_only: true,
                one_writer: false,
                truncated_by_another: false,
                unchanged_since_read: false,
                renamed_away: false,
                modifier_start: 0,
            };
            kernel_login_unit_writer_owned(&fe, &raw, (&root, owner), &cg);
            let rule = nn_core::fim::rules::NnLFim019WtmpBtmpTampered;
            (
                unit_of(&fe),
                rule.evaluate(&Event::Fim(fe)).map(|v| v.severity),
            )
        };
        let one = FIM_WRITE_ONE_WRITER | FIM_WRITE_APPEND_ONLY;
        let (kept, verdict) = judge(id_of(&utmp), unit_cg, 0, one);
        assert_eq!(
            (kept, verdict),
            (Some("systemd-update-utmp.service"), None),
            "the unit's"
        );
        let (kept, verdict) = judge(id_of(&utmp), removed, 0, one);
        assert_eq!(
            (kept, verdict),
            (Some(UTMP_UNIT_GONE), None),
            "its cgroup gone"
        );
        // the attack shapes: High, as before
        for (image, cgroup, uid, flags, why) in [
            (id_of(&copy), unit_cg, 0, one, "a copy"),
            (id_of(&utmp), session, 0, one, "a session's scope"),
            (id_of(&utmp), cron, 0, one, "another unit"),
            (id_of(&utmp), unit_cg, 1000, one, "not root"),
            (
                id_of(&utmp),
                unit_cg,
                0,
                FIM_WRITE_APPEND_ONLY,
                "another writer folded in",
            ),
            ((0, 0), unit_cg, 0, one, "no identity recorded"),
            (id_of(&utmp), 0, 0, one, "no cgroup recorded"),
        ] {
            let (kept, verdict) = judge(image, cgroup, uid, flags);
            assert_eq!(kept, None, "{why}");
            assert_eq!(verdict, Some(nn_model::Severity::High), "{why}");
        }
    }

    /// Lot 373 (named, the review of #580, F4: the walk stopped at depth 5
    /// and said "not read" whenever a directory existed there — a user
    /// manager's unit, `/user.slice/user-1000.slice/user@1000.service/
    /// app.slice/<unit>`, on any desktop — so a removed oneshot's cgroup was
    /// never found gone and its shutdown record stayed High): every level is
    /// read; a cgroup below a user manager's units is found; the id of a
    /// removed one is gone; a directory that cannot be read leaves it not
    /// read (fails closed).
    #[test]
    fn a_removed_cgroup_is_found_gone_below_a_user_manager_s_units() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let t = TempDir::new().unwrap();
        let cg = t.path().join("cgroup");
        std::fs::create_dir_all(&cg).unwrap();
        std::fs::write(cg.join("cgroup.controllers"), b"cpu memory pids\n").unwrap();
        let mkcg = |rel: &str| {
            let d = cg.join(rel);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::metadata(&d).unwrap().ino()
        };
        let user = "user.slice/user-1000.slice/user@1000.service/app.slice";
        mkcg(&format!("{user}/app-gnome-terminal.scope"));
        let deep = mkcg(&format!(
            "{user}/podman-1.scope/container/libpod-payload/init.scope/inner"
        ));
        let removed = mkcg("system.slice/systemd-update-utmp.service");
        std::fs::remove_dir(cg.join("system.slice/systemd-update-utmp.service")).unwrap();
        assert_eq!(cgroup_now(&cg, removed), CgroupNow::Gone, "removed");
        assert_eq!(
            cgroup_now(&cg, deep),
            CgroupNow::At(format!(
                "/{user}/podman-1.scope/container/libpod-payload/init.scope/inner"
            )),
            "found at depth 9"
        );
        // a directory not read: not gone (root reads every mode)
        if unsafe { libc::geteuid() } != 0 {
            let locked = cg.join("system.slice");
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            let seen = cgroup_now(&cg, removed);
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(seen, CgroupNow::Unread, "a directory not read");
        }
    }

    /// Lot 373 (named, the rc7 soak: rsyslogd's last flush at the host's
    /// shutdown, NN-L-FIM-005 High — its `/proc` gone, its exec older than
    /// the agent): the writer's image as the kernel recorded it at the
    /// write names the packaged rsyslog daemon by its device and inode; a
    /// copy, a file in a directory another user may write, no identity
    /// recorded name nothing.
    #[test]
    fn a_gone_writer_s_image_is_named_by_the_kernel_s_identity() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let t = TempDir::new().unwrap();
        let root = t.path().join("root");
        let put = |path: &str| {
            let f = root.join(path.trim_start_matches('/'));
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, path.as_bytes()).unwrap();
            for d in [f.parent().unwrap(), f.as_path()] {
                let mut p = std::fs::metadata(d).unwrap().permissions();
                p.set_mode(p.mode() & !0o022);
                std::fs::set_permissions(d, p).unwrap();
            }
            let m = std::fs::metadata(&f).unwrap();
            (
                crate::fim::attach::stat_dev_to_kernel_dev(m.dev()),
                m.ino(),
                m.uid(),
            )
        };
        let (dev, ino, owner) = put("/usr/sbin/rsyslogd");
        let (cdev, cino, _) = put("/opt/rsyslogd");
        let images = || ["/usr/sbin/rsyslogd", "/sbin/rsyslogd"].into_iter();
        let mut raw = fake_raw(1, 2, FimOp::Modified as u8);
        (raw.writer_exe_dev, raw.writer_exe_ino) = (dev, ino);
        assert_eq!(
            image_named_among(&raw, &root, images(), owner),
            Some("/usr/sbin/rsyslogd")
        );
        (raw.writer_exe_dev, raw.writer_exe_ino) = (cdev, cino);
        assert_eq!(
            image_named_among(&raw, &root, images(), owner),
            None,
            "a copy"
        );
        (raw.writer_exe_dev, raw.writer_exe_ino) = (0, 0);
        assert_eq!(
            image_named_among(&raw, &root, images(), owner),
            None,
            "none recorded"
        );
        (raw.writer_exe_dev, raw.writer_exe_ino) = (dev, ino);
        assert_eq!(
            image_named_among(&raw, &root, images(), owner + 1),
            None,
            "another owner"
        );
        let dir = root.join("usr/sbin");
        let mut p = std::fs::metadata(&dir).unwrap().permissions();
        p.set_mode(p.mode() | 0o002);
        std::fs::set_permissions(&dir, p).unwrap();
        assert_eq!(
            image_named_among(&raw, &root, images(), owner),
            None,
            "a writable directory"
        );
        // NN-L-FIM-005's FP-1 then reads the daemon's append as its own
        assert!(nn_core::fim::rules::RSYSLOGD_EXES.contains(&"/usr/sbin/rsyslogd"));
    }

    /// `/proc/<pid>/stat` of a process started `ticks` clock ticks after
    /// boot.
    fn stat_started(pid: u32, ticks: u64) -> String {
        format!("{pid} (systemd-update-) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {ticks} 0 0\n")
    }

    /// The review of #556 (F6, named): the writer of a login record exited
    /// and the utmp unit's next fork took its pid before the drain read
    /// `/proc/<pid>` — the drain kept the unit's fact for the earlier
    /// writer's write. The process at the pid must have started no later
    /// than the write (`stat`'s start against the record's time): one
    /// started after it, or one whose start cannot be read, keeps nothing
    /// (fails on the lot's first head: the pid alone was read).
    #[test]
    fn a_login_record_writer_s_pid_reused_since_keeps_no_unit() {
        use nn_core::fim::unit_writers::unit_of;
        use std::os::unix::fs::symlink;
        let t = TempDir::new().unwrap();
        let (root, proc) = (t.path().join("root"), t.path().join("proc"));
        let utmp = root.join("usr/lib/systemd/systemd-update-utmp");
        std::fs::create_dir_all(utmp.parent().unwrap()).unwrap();
        std::fs::write(&utmp, b"utmp image, 556").unwrap();
        let tick = 1_000_000_000 / crate::known_system_prog::clk_tck();
        let process = |pid: u32, stat: Option<String>| {
            let d = proc.join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            symlink(&utmp, d.join("exe")).unwrap();
            std::fs::write(
                d.join("cgroup"),
                "0::/system.slice/systemd-update-utmp.service\n",
            )
            .unwrap();
            if let Some(stat) = stat {
                std::fs::write(d.join("stat"), stat).unwrap();
            }
        };
        // the write at 100 s after boot
        let at = 100 * 1_000_000_000;
        let read = |pid: u32| {
            let fe = FimEvent {
                timestamp_ns: at,
                path: "/var/log/wtmp".into(),
                op: FimOp::Modified,
                new_sha256: None,
                baseline_sha256: None,
                new_size: Some(4096),
                baseline_size: Some(3712),
                modifier_exe: None,
                modifier_pid: pid,
                modifier_uid: 0,
                modifier_comm: "systemd-update-".into(),
                dest_path: None,
                child_truncated: false,
                wide_coverage: false,
                owner_uid: None,
                reader_dac_capable: false,
                capability: None,
                attrs: None,
                file_key: None,
                is_dir: false,
                moved_in: false,
                appends_only: false,
                one_writer: false,
                truncated_by_another: false,
                unchanged_since_read: false,
                renamed_away: false,
                modifier_start: 0,
            };
            read_login_unit_writer(&fe, 0, &proc, &root);
            unit_of(&fe)
        };
        process(
            35_600,
            Some(stat_started(35_600, 50 * 1_000_000_000 / tick)),
        );
        assert_eq!(read(35_600), Some("systemd-update-utmp.service"));
        process(35_601, Some(stat_started(35_601, at / tick)));
        assert_eq!(
            read(35_601),
            Some("systemd-update-utmp.service"),
            "the same tick"
        );
        // CONTROLS: started after the write (its pid reused), no start
        // (suspended time aside: an hour later)
        process(
            35_602,
            Some(stat_started(35_602, (at + 3_600_000_000_000) / tick)),
        );
        assert_eq!(read(35_602), None, "a pid reused since");
        process(35_603, None);
        assert_eq!(read(35_603), None, "no start read");
    }

    /// Lot 348 (named; lot 347's F6 residual): a descriptor another process
    /// held open past the login record writer's exit lets the record leave
    /// the kernel later than the write, and a pid handed out again before
    /// that close names a process started BEFORE the record's time — the
    /// unit's next fork. A record carrying its writer's start
    /// (`modifier_start`) keeps the unit only for the process that started
    /// then; a record without one keeps lot 347's check.
    #[test]
    fn a_login_record_held_open_past_its_writer_s_exit_keeps_no_unit() {
        use nn_core::fim::unit_writers::unit_of;
        use std::os::unix::fs::symlink;
        let t = TempDir::new().unwrap();
        let (root, proc) = (t.path().join("root"), t.path().join("proc"));
        let utmp = root.join("usr/lib/systemd/systemd-update-utmp");
        std::fs::create_dir_all(utmp.parent().unwrap()).unwrap();
        std::fs::write(&utmp, b"utmp image, 348").unwrap();
        let tick = 1_000_000_000 / crate::known_system_prog::clk_tck();
        let s = 1_000_000_000u64;
        let process = |pid: u32, start_ticks: u64| {
            let d = proc.join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            symlink(&utmp, d.join("exe")).unwrap();
            std::fs::write(
                d.join("cgroup"),
                "0::/system.slice/systemd-update-utmp.service\n",
            )
            .unwrap();
            std::fs::write(d.join("stat"), stat_started(pid, start_ticks)).unwrap();
        };
        // the record leaves at the last close, 100 s after boot
        let at = 100 * s;
        let read = |pid: u32, writer_start: u64| {
            let fe = FimEvent {
                timestamp_ns: at,
                path: "/var/log/wtmp".into(),
                op: FimOp::Modified,
                new_sha256: None,
                baseline_sha256: None,
                new_size: Some(4096),
                baseline_size: Some(3712),
                modifier_exe: None,
                modifier_pid: pid,
                modifier_uid: 0,
                modifier_comm: "systemd-update-".into(),
                dest_path: None,
                child_truncated: false,
                wide_coverage: false,
                owner_uid: None,
                reader_dac_capable: false,
                capability: None,
                attrs: None,
                file_key: None,
                is_dir: false,
                moved_in: false,
                appends_only: false,
                one_writer: false,
                truncated_by_another: false,
                unchanged_since_read: false,
                renamed_away: false,
                modifier_start: 0,
            };
            read_login_unit_writer(&fe, writer_start, &proc, &root);
            unit_of(&fe)
        };
        // the writer started at 50 s; the process at its pid now at 90 s —
        // before the record's time, after the writer
        process(34_800, 90 * s / tick);
        assert_eq!(
            read(34_800, 50 * s),
            None,
            "the pid reused before the close"
        );
        // lot 347's check alone let it through
        assert_eq!(read(34_800, 0), Some("systemd-update-utmp.service"));
        // CONTROL: the writer itself (its start, within the tick)
        process(34_801, 50 * s / tick);
        assert_eq!(read(34_801, 50 * s), Some("systemd-update-utmp.service"));
    }

    /// The review of #556 (F5): the record size the unit's append is told
    /// by is glibc's `struct utmp` on this architecture.
    #[cfg(target_env = "gnu")]
    #[test]
    fn the_utmp_record_len_is_glibc_s() {
        assert_eq!(
            nn_core::fim::unit_writers::UTMP_RECORD_LEN,
            std::mem::size_of::<libc::utmpx>() as u64
        );
    }
}
