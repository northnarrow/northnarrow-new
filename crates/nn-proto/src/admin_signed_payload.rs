//! Signed administrative payload for Tappa 8 operations
//! (`docs/design/TAPPA8_ED25519_ADMIN_OVERRIDE_DESIGN.md` §6.3).
//!
//! Every operation that mutates protected agent state — `unlock`,
//! `shutdown`, `force-posture`, `rotate-keys`, `audit-read` — carries
//! an Ed25519 signature over a [`SignedPayload`]. Putting the
//! operation **inside** the signed scope (rather than signing only
//! the server nonce as the legacy unlock path does) prevents
//! cross-operation signature replay: a signature minted for `unlock`
//! cannot be presented in a `shutdown` frame even if the wire
//! variants happened to overlap byte-for-byte.
//!
//! ## Signed bytes
//!
//! The bytes the Ed25519 key signs are
//!
//! ```text
//! signing_input = SHA-512(SIGNED_PAYLOAD_DOMAIN_SEP || cbor(SignedPayload))
//! ```
//!
//! — i.e. a 64-byte digest, not the raw CBOR. Pre-hashing reduces the
//! signing surface to a fixed-size constant regardless of how big
//! `extra` is, and the explicit byte-string domain separator
//! [`SIGNED_PAYLOAD_DOMAIN_SEP`] (`b"northnarrow.admin.v1"`) makes a
//! signature on an admin payload computationally distinct from
//! signatures over any other NorthNarrow payload type that might
//! exist in the future. Verification re-serialises locally and
//! re-hashes; we never trust a peer-supplied digest.
//!
//! ## Wire shape
//!
//! ```text
//! SignedPayload = {
//!     op:        OperationCode (u8 discriminant on the wire),
//!     nonce:     [u8; 32],   // server-issued, one-shot
//!     ts:        u64,        // client wall-clock, seconds since epoch
//!     agent_id:  [u8; 16],   // agent install UUID (design §6.5)
//!     extra:     OperationExtra,
//! }
//! ```
//!
//! The serialisation format is CBOR (RFC 8949) via `ciborium`.
//! Deterministic re-encoding of the same Rust value is a load-bearing
//! property (verification compares bytes after re-serialisation); see
//! the `cbor_encoding_is_deterministic` test for the regression
//! anchor.
//!
//! ## Why this commit doesn't wire anything to the dispatcher
//!
//! A2 is the value-and-verify layer only. The agent's `admin_socket`
//! dispatcher continues to handle the existing `Unlock` /
//! `ChallengeRequest` / `Status` variants with the pre-Tappa-8
//! signing semantics. The dispatcher gains a code path that consumes
//! `SignedPayload` when commit A7 lands `AdminMessage::ShutdownRequest`
//! and the new operations actually arrive on the wire.
//!
//! ## Threat-model note (design §1.3 row "Off-host attacker with a
//! ## captured nonce + old signature")
//!
//! The signed payload binds (a) the server-issued nonce, (b) a
//! client-supplied timestamp the server checks against its own clock
//! in A4, and (c) the per-agent install UUID. A captured signature
//! is rejected by at least one of these three layers on every
//! plausible replay attempt — same-host (nonce already consumed),
//! later-boot (timestamp skew), different-host (`agent_id` mismatch).

use alloc::string::String;
use alloc::vec::Vec;

use ed25519_dalek::{SIGNATURE_LENGTH, Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::posture_types::PostureKind;

/// Domain-separation prefix mixed into the SHA-512 input before the
/// CBOR-encoded payload. Format is `northnarrow.<scope>.v<version>`;
/// bump the trailing `v1` only when the signing rules themselves
/// change in a backward-incompatible way (NOT when adding a new
/// [`OperationCode`] variant — the existing scheme already covers
/// new ops by virtue of `op` being inside the signed scope).
pub const SIGNED_PAYLOAD_DOMAIN_SEP: &[u8] = b"northnarrow.admin.v1";

/// Length of the SHA-512 digest the Ed25519 key actually signs.
pub const SIGNING_DIGEST_LEN: usize = 64;

/// Numeric operation tag carried in [`SignedPayload::op`]. Values are
/// **stable on the wire** — never renumber. New operations append to
/// the bottom of the enum and pick the next free discriminant. The
/// `serde(into = "u8", try_from = "u8")` attribute pair makes the
/// wire form a bare `u8`, so the CBOR shape matches the design spec
/// (`op: u8`) while Rust retains the type-safety of the enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
#[repr(u8)]
pub enum OperationCode {
    Unlock = 1,
    Shutdown = 2,
    ForcePosture = 3,
    RotateKeysAdd = 4,
    RotateKeysRevoke = 5,
    AuditRead = 6,
    /// Tappa 9 (C1) — operator-initiated FIM baseline
    /// (re)computation. Authorised by `Role::FimManage`.
    FimBaseline = 7,
    /// Tappa 9 (C1) — operator-initiated read of the chained
    /// `fim_drift.jsonl`. Authorised by `Role::FimRead`.
    FimReport = 8,
    /// Tappa 9 (C7) — operator-initiated read of in-process FIM
    /// state: token-bucket counts, paths watched, last baseline
    /// timestamp. No on-disk side effects. Authorised by
    /// `Role::FimRead` (read-only).
    FimStatus = 9,
    /// Tappa 9.5 (K1) — operator-initiated canary token
    /// deployment (file / process / network listener / credential).
    /// Authorised by `Role::CanaryManage` (design §12 Q7 split-
    /// role lock-in).
    CanaryDeploy = 10,
    /// Tappa 9.5 (K1) — operator-initiated read of the chained
    /// `canaries.jsonl` registry. Read-only; authorised by
    /// `Role::CanaryRead` (lower-privilege role per §12 Q7).
    CanaryList = 11,
    /// Tappa 9.5 (K1) — operator-initiated canary retirement
    /// (removes the file / kills the listener / removes the
    /// binary + appends a `burn` row to the registry chain).
    /// Authorised by `Role::CanaryManage`.
    CanaryBurn = 12,
    /// Tappa 9.5 (K1) — operator-initiated reset of a tripped
    /// canary's `tripped` flag (single-trip semantics per §12 Q2;
    /// after a refresh, subsequent accesses fire the rule again).
    /// Authorised by `Role::CanaryManage`.
    CanaryRefresh = 13,
    /// Tappa 10 (N1) — operator-initiated read of the chained
    /// `netflow.jsonl` (§4.4). Optional `since_unix_ts` filter
    /// mirrors `AuditRead` / `FimReport`. Authorised by
    /// `Role::NetRead`.
    ///
    /// Wire-byte note: design §9 reserved code `10` here, but
    /// the Tappa 9.5 K1 canary ops landed first and own
    /// 10..=13. Per the append-only / never-renumber rule, the
    /// Net* codes pick the next free discriminants (14..=17).
    NetFlows = 14,
    /// Tappa 10 (N1) — operator-initiated snapshot of the
    /// in-process listener set (§4.3 / §9). No filter today;
    /// empty extra. Authorised by `Role::NetRead`.
    NetListeners = 15,
    /// Tappa 10 (N1) — operator-initiated DNS-attribution
    /// lookup for a destination IP (§6.2 / §9). Authorised
    /// by `Role::NetRead`.
    NetResolve = 16,
    /// Tappa 10 (N1) — operator-initiated TLS fingerprint
    /// dump for a single flow_id, surfacing JA3 / JA4 / SNI /
    /// ALPN + the raw ClientHello bytes for forensic review
    /// (§9). Authorised by `Role::NetRead`.
    NetFingerprint = 17,
    /// FIM-009 self-upgrade (§15.1) — operator-signed, TTL'd grant
    /// authorising a trusted local installer to (a) suspend the
    /// `inode_protect` FS pin and (b) rewrite the agent's OWN systemd
    /// units without NN-L-FIM-009 killing the writer, for the duration
    /// of an in-place upgrade. Authorised by [`Role::TrustedInstaller`];
    /// verified 1-of-N (M=1) via the standard signed-payload quorum.
    TrustedInstallerGrant = 18,
    /// Tappa 9.0.b — operator-initiated read of the last N persisted
    /// detections from the chained `detections.jsonl` (9.0.a store),
    /// newest-first, with optional filters (since/until time bounds,
    /// min_severity, status, sensor, path). Read-only; authorised by
    /// the low-privilege [`Role::TelemetryRead`]. The filters live in
    /// [`DetectionsExtra`] inside the signed scope.
    Detections = 19,
    /// Tappa 9.0.c — operator-initiated triage status change on a
    /// persisted detection (`Open` → `Acknowledged` → `Investigating`
    /// → `Resolved` / `FalsePositive`). Event-sourced: a verified
    /// request appends a `StatusEvent` to a SEPARATE signed chain
    /// (`status_events.jsonl`); `detections.jsonl` is never mutated.
    /// Authorised by the [`Role::Triage`] role (control roles do NOT
    /// implicitly get set-status). The target id + new status + note
    /// live in [`DetectionSetStatusExtra`] inside the signed scope.
    DetectionSetStatus = 20,
    /// Tappa 10.8 — store an operator overlay (`*.local`) in
    /// `/etc/northnarrow` together with its signature. The agent loads an
    /// overlay at boot only if a key carrying [`Role::ConfigManage`] signed
    /// its exact content. Authorised by `Role::ConfigManage`, 1-of-N.
    ConfigOverlaySet = 21,
    /// External audit CMB-016 — read what the response layer holds on
    /// this host: contained processes, quarantined files, the COMBAT
    /// stage. Read-only; authorised by `Role::AuditRead`.
    ResponseStatus = 22,
    /// External audit CMB-016 — release one process from the cgroup
    /// scope the agent moved it to (blocked or throttled). Authorised
    /// by `Role::ResponseManage`.
    ResponseRelease = 23,
    /// External audit CMB-016 — write one quarantined file back out of
    /// the vault. Authorised by `Role::ResponseManage`.
    ResponseRestore = 24,
    /// External audit ASK-009 (lab PR 213) — read the telemetry counters
    /// the unsigned `status` no longer carries (ring drops and rejected
    /// records, the netflow pacing and evictions, `FLOW_SOCK_MAP`, the
    /// inactive network rules, the encrypted-flow counts, detect-only, the
    /// COMBAT evidence gaps). Read-only; authorised by `Role::AuditRead` or
    /// `Role::TelemetryRead`, 1-of-N.
    TelemetryStatus = 25,
    /// Lab PR 222 (copy on first write, capability C19) — restore the
    /// files a process tree rewrote, or every file copied since a time,
    /// from the guard's journal. Authorised by `Role::ResponseManage`,
    /// 1-of-N: a restore writes into users' files. `dry_run` only plans.
    RemediateRansomware = 26,
    /// Lot 379 (pre-alpha F7-1) — acknowledge the signed integrity findings
    /// `nn-admin status` holds, through one row of the audit log
    /// ([`IntegrityAcknowledgeExtra::through_row`]): the agent signs the
    /// acknowledgement (`integrity_acknowledged`, naming the key) and the
    /// findings whose newest row is at or before that row leave the status;
    /// their rows stay in the chain, and a finding signed after it is held
    /// again. Authorised by `Role::Triage` (acknowledging is triage) or
    /// `Role::ConfigManage` (the control role the install's key carries),
    /// 1-of-N.
    IntegrityAcknowledge = 27,
    /// Lot 2.1 (S2 scaffold, the per-tree window) — [`Self::TrustedInstallerGrant`]
    /// for one process tree: the signed scope names the window's root, an
    /// ancestor of the requester by its pid and start
    /// ([`TrustedInstallerTreeGrantExtra`]), and the window lifts its
    /// refusals for that tree alone. Authorised by
    /// [`Role::TrustedInstaller`], 1-of-N, as the plain grant. Declared by
    /// the scaffold; the agent arms it from lot 2.3 (design:
    /// `docs/design/ANTITAMPER_TRUST_MODEL.md`, "Trusted-installer window
    /// per process tree").
    TrustedInstallerTreeGrant = 28,
}

impl From<OperationCode> for u8 {
    fn from(op: OperationCode) -> Self {
        op as u8
    }
}

impl TryFrom<u8> for OperationCode {
    type Error = SignedPayloadError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::Unlock),
            2 => Ok(Self::Shutdown),
            3 => Ok(Self::ForcePosture),
            4 => Ok(Self::RotateKeysAdd),
            5 => Ok(Self::RotateKeysRevoke),
            6 => Ok(Self::AuditRead),
            7 => Ok(Self::FimBaseline),
            8 => Ok(Self::FimReport),
            9 => Ok(Self::FimStatus),
            10 => Ok(Self::CanaryDeploy),
            11 => Ok(Self::CanaryList),
            12 => Ok(Self::CanaryBurn),
            13 => Ok(Self::CanaryRefresh),
            14 => Ok(Self::NetFlows),
            15 => Ok(Self::NetListeners),
            16 => Ok(Self::NetResolve),
            17 => Ok(Self::NetFingerprint),
            18 => Ok(Self::TrustedInstallerGrant),
            19 => Ok(Self::Detections),
            20 => Ok(Self::DetectionSetStatus),
            21 => Ok(Self::ConfigOverlaySet),
            22 => Ok(Self::ResponseStatus),
            23 => Ok(Self::ResponseRelease),
            24 => Ok(Self::ResponseRestore),
            25 => Ok(Self::TelemetryStatus),
            26 => Ok(Self::RemediateRansomware),
            27 => Ok(Self::IntegrityAcknowledge),
            28 => Ok(Self::TrustedInstallerTreeGrant),
            other => Err(SignedPayloadError::UnknownOperationCode(other)),
        }
    }
}

/// Admin-key role tag carried in [`RotateKeysAddExtra::roles`] and
/// (in commit A5) parsed out of `/etc/northnarrow/admin.pub` lines.
/// Same wire-stability rules as [`OperationCode`].
///
/// Role-to-operation mapping (design §4 table):
/// - `Unlock` authorises `unlock`
/// - `Shutdown` authorises `shutdown` (quorum member)
/// - `ForcePosture` authorises `force-posture`
/// - `RotateKeys` authorises `rotate-keys add`/`revoke` (quorum member)
/// - `AuditRead` authorises `audit-read`
/// - `All` is the break-glass role — authorises any of the above
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
#[repr(u8)]
pub enum Role {
    Unlock = 1,
    Shutdown = 2,
    ForcePosture = 3,
    RotateKeys = 4,
    AuditRead = 5,
    /// Tappa 9 (C1) — authorises `fim baseline` (compute + write
    /// new baseline rows) AND the `disable:` list in
    /// `fim-paths.local` (Q7 resolution). Operationally the
    /// higher-privilege FIM role.
    FimManage = 6,
    /// Tappa 9 (C1) — authorises `fim status` + `fim report`
    /// (read the chained drift log + acknowledge entries). The
    /// lower-privilege FIM role; defaults to operators who hold
    /// `AuditRead` since FIM read is the same trust level.
    FimRead = 7,
    /// Tappa 9.5 (K1) — authorises `canary list` (read-only
    /// access to the chained `canaries.jsonl` registry). Lower-
    /// privilege canary role per design §12 Q7 split-role
    /// lock-in. Audit-only operators (IR, compliance) get this
    /// without deploy authority.
    CanaryRead = 8,
    /// Tappa 9.5 (K1) — authorises `canary deploy` / `canary
    /// burn` / `canary refresh`. Higher-privilege canary role
    /// per §12 Q7. Operational operators (sysadmins) get this
    /// for the full surface.
    CanaryManage = 9,
    /// Tappa 10 (N1) — authorises `nn-admin net flows /
    /// listeners / resolve / fingerprint` (the read surface).
    /// Same trust level as `AuditRead` + `FimRead` — pure
    /// observation, no mutation.
    ///
    /// Wire-byte note: design §9 reserved `8` for this role, but
    /// Tappa 9.5 K1 landed `CanaryRead = 8` / `CanaryManage = 9`
    /// first. Per the append-only rule, NetRead picks the next
    /// free discriminant (10).
    NetRead = 10,
    /// Tappa 10 (N1) — authorises future V1.1 mutating Net
    /// ops (e.g. `nn-admin net add-blocklist <ip>`). Reserved
    /// now so the discriminant is stable before any caller
    /// exists; no op currently maps to it.
    NetManage = 11,
    /// FIM-009 self-upgrade (§15.1) — authorises
    /// [`OperationCode::TrustedInstallerGrant`]: arming the TTL'd
    /// trusted-installer override that suspends the FS pin and
    /// downgrades NN-L-FIM-009 for the agent's own units during an
    /// in-place upgrade. High-privilege (peer of `rotate-keys` /
    /// `shutdown`); never in a key's default allowlist.
    TrustedInstaller = 12,
    /// Tappa 9.0.b — authorises the read-only `detections` verb
    /// (read the last N persisted detections). Lowest-privilege
    /// telemetry role: it gates [`OperationCode::Detections`] and is
    /// the canonical home for read-only telemetry the local dashboard
    /// needs, and per design it subsumes `audit-read` (a telemetry-read
    /// key is the same observation-only trust level — it may read the
    /// audit log). It NEVER authorises control ops — `unlock`,
    /// `trusted-installer`, `rotate-keys`, `shutdown`, `force-posture`.
    /// The trust gradient is read (telemetry-read) < control: a
    /// telemetry-read-only key reads detections but cannot touch COMBAT.
    /// Never in a key's default allowlist; operators add it explicitly.
    TelemetryRead = 13,
    /// Tappa 9.0.c — authorises [`OperationCode::DetectionSetStatus`]
    /// (change a persisted detection's triage status). The triage role
    /// SUBSUMES [`Role::TelemetryRead`]: a triage key can both read the
    /// detections it triages AND change their status, so an operator
    /// running triage needs only this one role. It does NOT confer any
    /// control authority (`unlock` / `force-posture` / `rotate-keys` /
    /// `shutdown` / `trusted-installer`); conversely a control role does
    /// NOT confer triage — set-status requires this role explicitly.
    /// Never in a key's default allowlist; operators add it explicitly.
    Triage = 14,
    /// Tappa 10.8 — authorises [`OperationCode::ConfigOverlaySet`] and
    /// is the role the agent requires in an overlay's signature at boot
    /// (`*.local` allowlists, blocklists, FIM paths, posture carve-outs).
    /// An overlay changes what the agent detects, so it is a control
    /// role: never in a key's default allowlist; `install.sh` grants it to
    /// the key it bootstraps.
    ConfigManage = 15,
    /// External audit CMB-016 — authorises undoing a response action:
    /// [`OperationCode::ResponseRelease`] and
    /// [`OperationCode::ResponseRestore`]. A restore can put a malicious
    /// file back on disk, so this is a control role of its own: never in
    /// a key's default allowlist, and `All` is the only other role that
    /// carries it.
    ResponseManage = 16,
    All = 255,
}

impl From<Role> for u8 {
    fn from(r: Role) -> Self {
        r as u8
    }
}

impl TryFrom<u8> for Role {
    type Error = SignedPayloadError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::Unlock),
            2 => Ok(Self::Shutdown),
            3 => Ok(Self::ForcePosture),
            4 => Ok(Self::RotateKeys),
            5 => Ok(Self::AuditRead),
            6 => Ok(Self::FimManage),
            7 => Ok(Self::FimRead),
            8 => Ok(Self::CanaryRead),
            9 => Ok(Self::CanaryManage),
            10 => Ok(Self::NetRead),
            11 => Ok(Self::NetManage),
            12 => Ok(Self::TrustedInstaller),
            13 => Ok(Self::TelemetryRead),
            14 => Ok(Self::Triage),
            15 => Ok(Self::ConfigManage),
            16 => Ok(Self::ResponseManage),
            255 => Ok(Self::All),
            other => Err(SignedPayloadError::UnknownRole(other)),
        }
    }
}

/// Op-specific signed-scope fields for [`OperationCode::Unlock`].
/// Empty today — the nonce + ts + agent_id binding in the outer
/// [`SignedPayload`] is sufficient. Kept as a named struct (not a
/// unit variant) so a future field addition is backward-compatible
/// at the CBOR level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UnlockExtra {}

/// Op-specific signed-scope fields for [`OperationCode::Shutdown`].
/// `grace_secs` is the operator-chosen window the agent will use to
/// drain work before exit (design §10.2, default 30, cap 300).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShutdownExtra {
    pub grace_secs: u32,
}

/// Op-specific signed-scope fields for
/// [`OperationCode::ForcePosture`] (design §12.2). The target state
/// is fully arbitrary — the production rule is that any
/// state→state transition is allowed under the `force-posture` role,
/// and the audit log captures both source and target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForcePostureExtra {
    pub target: PostureKind,
}

/// Op-specific signed-scope fields for [`OperationCode::RotateKeysAdd`]
/// (design §7.2). `new_pubkey` is the raw 32-byte Ed25519 verifying
/// key to install. `roles` is the (non-empty) role allowlist the
/// new key is being installed with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateKeysAddExtra {
    pub new_pubkey: [u8; 32],
    pub roles: Vec<Role>,
}

/// Op-specific signed-scope fields for
/// [`OperationCode::RotateKeysRevoke`] (design §7.3). `fingerprint`
/// is the 4-byte short form `SHA-256(pubkey)[..4]` already used by
/// the existing `nn-admin verify-keys` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateKeysRevokeExtra {
    pub fingerprint: [u8; 4],
}

/// Op-specific signed-scope fields for [`OperationCode::AuditRead`]
/// (design §5.2, §9.3). `since_unix_ts` is the lower-bound filter
/// for the streamed export; `None` means "from genesis."
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuditReadExtra {
    pub since_unix_ts: Option<u64>,
}

/// Op-specific signed-scope fields for [`OperationCode::FimBaseline`]
/// (Tappa 9 design §5 + §6.1). Empty today — the agent's default
/// behaviour is to rebaseline every path in `WATCHED_PATHS`. A
/// future field could narrow to a single path; kept as a named
/// struct (not a unit variant) so a future addition is backward-
/// compatible at the CBOR level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FimBaselineExtra {}

/// Op-specific signed-scope fields for [`OperationCode::FimReport`]
/// (Tappa 9 design §6.3 + §9). `since_unix_ts` filters the streamed
/// drift log to events at-or-after the threshold; `None` means
/// "from genesis."
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FimReportExtra {
    pub since_unix_ts: Option<u64>,
}

/// Op-specific signed-scope fields for [`OperationCode::FimStatus`]
/// (Tappa 9 C7 — C6 deferral). Empty today; the response carries
/// the entire status snapshot. Kept as a named struct (not a unit
/// variant) so a future filter field can be added without an op
/// renumber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FimStatusExtra {}

/// Op-specific signed-scope fields for [`OperationCode::CanaryDeploy`]
/// (Tappa 9.5 design §4 + §7.1). Carries the operator's chosen
/// canary type tag + the per-type deployment data the dispatch
/// renders into the registry. Path / port / cred family vary by
/// type — kept as a discriminated union in the payload so the
/// signature scope binds the exact deployment intent the
/// operator approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryDeployExtra {
    /// Operator-supplied human-readable canary name. Used as the
    /// primary reference in `nn-admin canary list` output.
    pub name: String,
    /// The kind of canary being deployed — see [`CanaryTypeWire`].
    pub canary_type: CanaryTypeWire,
    /// Type-specific deployment payload (path, port, etc.).
    pub deployment: CanaryDeploymentWire,
}

/// Op-specific signed-scope fields for [`OperationCode::CanaryList`]
/// (Tappa 9.5 design §7.2). Empty today — the response carries
/// the full registry JSONL body. Kept as a named struct so a
/// future filter (`since_unix_ts`, `tripped_only`) can be added
/// without an op renumber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CanaryListExtra {}

/// Op-specific signed-scope fields for [`OperationCode::CanaryBurn`]
/// (Tappa 9.5 design §7.3). `canary_id` is the per-canary stable
/// ID (`SHA-256(name || deployed_at || salt)[..16]`) the operator
/// references via `nn-admin canary burn <id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryBurnExtra {
    pub canary_id: String,
}

/// Op-specific signed-scope fields for
/// [`OperationCode::CanaryRefresh`] (Tappa 9.5 design §7.4).
/// Same `canary_id` shape as `CanaryBurnExtra`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryRefreshExtra {
    pub canary_id: String,
}

/// Op-specific signed-scope fields for [`OperationCode::NetFlows`]
/// (Tappa 10 design §4.4 + §9). `since_unix_ts` filters the streamed
/// `netflow.jsonl` body — `None` means "from chain genesis."
/// Mirrors [`AuditReadExtra`] / [`FimReportExtra`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetFlowsExtra {
    pub since_unix_ts: Option<u64>,
}

/// Op-specific signed-scope fields for
/// [`OperationCode::NetListeners`] (Tappa 10 design §4.3 + §9).
/// Empty today — the response carries the full in-process
/// listener snapshot. Named struct so a future `family_filter`
/// or `proto_filter` can be added without an op renumber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetListenersExtra {}

/// Op-specific signed-scope fields for [`OperationCode::NetResolve`]
/// (Tappa 10 design §6.2 + §9). `ip` is the destination address
/// the operator wants the DNS-cache QNAME for, as a string so
/// the wire form covers both IPv4 + IPv6 without two op codes.
/// The agent parses it via `IpAddr::from_str` server-side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetResolveExtra {
    pub ip: String,
}

/// Op-specific signed-scope fields for
/// [`OperationCode::NetFingerprint`] (Tappa 10 design §4.2 + §9).
/// `flow_id` is the 32-hex per-flow stable handle from
/// [`NetFlowEvent::flow_id`] — the operator typically pipes it
/// from a prior `nn-admin net flows` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetFingerprintExtra {
    pub flow_id: String,
}

/// Op-specific signed-scope fields for
/// [`OperationCode::TrustedInstallerGrant`] (FIM-009 self-upgrade,
/// §15.1). `window_secs` is the operator-chosen TTL of the override
/// window; the agent clamps it to a hard ceiling
/// (`MAX_TRUSTED_INSTALLER_WINDOW_SECS` in the agent) so a captured or
/// fat-fingered grant cannot hold the FS pin open indefinitely. The
/// window is INSIDE the signed scope, so it cannot be tampered after
/// signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedInstallerGrantExtra {
    pub window_secs: u32,
}

/// Lot 2.1 (S2 scaffold): the signed scope of
/// [`OperationCode::TrustedInstallerTreeGrant`] — the window's span, as
/// [`TrustedInstallerGrantExtra`]'s, and its root: the process whose tree
/// the window is for, named by its pid and its start (`starttime` of
/// `/proc/<pid>/stat`, clock ticks since boot: a pid reused since is
/// another process). The root is an ancestor of the requester (the
/// requester's parent by default, the package manager's process for a
/// package scriptlet, an operator's shell given by its pid); the agent
/// checks that it still is when it arms the window, and refuses PID 1, a
/// kernel thread and its own processes as roots.
///
/// Lot 2.3b (the admission policy, the design's section 1): the signed
/// scope also names what the root is ([`TreeRootKind`]), whether the
/// command of an `nn-admin window-run` reads a terminal (`interactive`: the
/// window is then degraded, and the grant record says so), and the digest
/// of the script a script root runs (`script_sha256`, SHA-256; zeros for
/// the other kinds): the agent admits only these roots. And the SHA-256 of
/// each file the operator accepts in the package managers' hook
/// directories or the loader's configuration although no package's
/// database vouches for it (`accepted_foreign`, at most
/// [`MAX_ACCEPTED_FOREIGN`]): the pre-grant check refuses the window for
/// any other such file (the design's section 3, "Code planted before the
/// window").
///
/// The fix round of #654 (D6, the renewal): `renew_generation`, when not
/// 0, makes the request the renewal of the open window of that generation
/// for the same root — its deadline moved to `window_secs` from now, never
/// past 600 s from the window's first grant; nothing else changes; 0 for a
/// new window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedInstallerTreeGrantExtra {
    pub window_secs: u32,
    pub root_pid: u32,
    pub root_start_ticks: u64,
    pub root_kind: TreeRootKind,
    pub interactive: bool,
    pub script_sha256: [u8; 32],
    pub accepted_foreign: Vec<[u8; 32]>,
    pub renew_generation: u64,
}

/// Lot 2.3b: the most digests [`TrustedInstallerTreeGrantExtra::accepted_foreign`]
/// carries (the agent refuses a request with more).
pub const MAX_ACCEPTED_FOREIGN: usize = 64;

/// Lot 2.3b: the kinds of root the agent admits for a window per process
/// tree (the design's section 1, "The admission policy"); anything else is
/// refused, signed with its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeRootKind {
    /// `nn-admin window-run -- <command>`: the root is that `nn-admin`
    /// process, the installed one (its image's `(dev, ino)`), and the
    /// requester.
    WindowRun,
    /// Our `install.sh` (or `uninstall.sh`): a shell that runs the script
    /// whose SHA-256 the request names, the requester's parent.
    InstallScript,
    /// A package manager (`dpkg`, `rpm`, `dnf`, `apt`) running a scriptlet
    /// of our package: the root runs that manager's packaged binary, and a
    /// process on the line is our package's scriptlet.
    PackageManager,
}

impl TreeRootKind {
    /// The kind's name, as the records and `nn-admin` print it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WindowRun => "window-run",
            Self::InstallScript => "install-script",
            Self::PackageManager => "package-manager",
        }
    }
}

/// Op-specific signed-scope fields for [`OperationCode::Detections`]
/// (Tappa 9.0.b). The optional fields are the operator's filter on
/// the streamed detection set; all are inside the signed scope so a
/// captured request cannot be re-scoped after signing.
///
/// - `limit` — the bounded "last N" cap. `0` means "server default"
///   ([`crate`]-side `DEFAULT_DETECTIONS_LIMIT`); the agent clamps it
///   to a hard ceiling so a huge value can't force an unbounded read.
/// - `since_unix_ts` / `until_unix_ts` — inclusive UNIX-seconds time
///   bounds on the detection's wall-clock `ts`. `None` = unbounded on
///   that side. Mirrors [`AuditReadExtra`] / [`FimReportExtra`].
/// - `min_severity` — keep detections at or above this severity rung
///   (`low` < `medium` < `high` < `critical`).
/// - `status` — exact-match the triage status (`open` / `acknowledged`
///   / `closed`).
/// - `sensor` — exact-match the originating sensor (`exec` / `file` /
///   `module-load` / `network` / `anti-tamper` / `canary`).
/// - `path` — substring match on what the record names: its executable
///   (`exe`), its file (`file`) or the acting principal's `comm`; a record
///   is kept when any of them contains it (the agent's
///   `DetectionFilter::subject_substr`, external audit ASK-018 — it was
///   `comm` only).
///
/// The enum-valued filters are carried as lowercase strings rather than
/// wire bytes so the wire shape never has to track the agent-side
/// `Sensor` / `DetectionStatus` discriminants (those types live in the
/// agent crate, not here); the agent parses them server-side.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DetectionsExtra {
    pub limit: u32,
    pub since_unix_ts: Option<u64>,
    pub until_unix_ts: Option<u64>,
    pub min_severity: Option<String>,
    pub status: Option<String>,
    pub sensor: Option<String>,
    pub path: Option<String>,
}

/// CLI default for `nn-admin detections --limit` when the operator
/// gives none (the wire carries `limit = 0` ⇒ this default). A live
/// dashboard wants the freshest handful, not the whole store.
pub const DEFAULT_DETECTIONS_LIMIT: usize = 50;

/// Op-specific signed-scope fields for
/// [`OperationCode::DetectionSetStatus`] (Tappa 9.0.c). The target
/// detection id, the new triage status, and an optional operator note
/// are all inside the signed scope so a captured request cannot be
/// re-targeted (id), re-stated (status), or re-annotated (note) after
/// signing.
///
/// - `id` — the monotonic detection id (from a prior `Detections`
///   read). The agent validates `1 <= id <= current_max_id` cheaply;
///   an out-of-range id is a clean "detection not found".
/// - `new_status` — the target triage status as a lowercase string
///   (`acknowledged` / `investigating` / `resolved` / `false-positive`).
///   It is carried as a string rather than a wire byte for the same
///   reason as [`DetectionsExtra`]'s enum filters: the agent-side
///   `DetectionStatus` discriminants live in the agent crate, not here,
///   so the wire shape never has to track them — the agent parses the
///   string server-side. `open` is deliberately not a settable target
///   (it is the initial state); an unrecognised string is rejected.
/// - `note` — optional free-text triage note recorded on the event.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DetectionSetStatusExtra {
    pub id: u64,
    pub new_status: String,
    pub note: Option<String>,
}

/// Canary kind tag. Wire-byte stability mirrors [`OperationCode`]
/// and [`Role`] (bare u8 via `serde(into = "u8", try_from = "u8")`):
/// append-only, new variants get the next free discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
#[repr(u8)]
pub enum CanaryTypeWire {
    /// File at a plausible path; OPEN is the signal. Reuses
    /// Tappa 9 C5.2 fim_file_open_observe hook (Q4 SHARE
    /// lock-in).
    File = 1,
    /// Executable at a plausible path; EXEC is the signal.
    /// Reuses Tappa 4 sched_process_exec.
    Process = 2,
    /// TCP listener on a deception port; any CONNECT is the
    /// signal. Network canary type relies on Tappa 10's
    /// `inet_csk_listen` (feature-gated dormant if Tappa 10
    /// hasn't shipped at K2 time).
    Network = 3,
    /// Credential file (subtype of File with template-rendered
    /// content from `/etc/northnarrow/canary-templates/`).
    Credential = 4,
}

impl From<CanaryTypeWire> for u8 {
    fn from(t: CanaryTypeWire) -> Self {
        t as u8
    }
}

impl TryFrom<u8> for CanaryTypeWire {
    type Error = SignedPayloadError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::File),
            2 => Ok(Self::Process),
            3 => Ok(Self::Network),
            4 => Ok(Self::Credential),
            other => Err(SignedPayloadError::UnknownCanaryType(other)),
        }
    }
}

/// Discriminated union of canary deployment payloads. Variant
/// order MUST track [`CanaryTypeWire`] — a `CanaryDeployExtra`
/// whose `canary_type` and `deployment` disagree is well-formed
/// at the CBOR layer but semantically invalid; the agent's
/// dispatch checks this invariant before persisting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanaryDeploymentWire {
    /// File or credential canary — absolute path on disk + the
    /// template family (for cred canaries) or `None` (for plain
    /// file canaries that the operator supplies content for
    /// out-of-band via a future K6 `--content-file` flag).
    File {
        path: String,
        template: Option<String>,
    },
    /// Process canary — absolute path of the canary binary +
    /// the fake argv[0] string the operator wants the binary
    /// to advertise (matches what `ps` shows; tunes the
    /// deception authenticity).
    Process { path: String, fake_arg0: String },
    /// Network listener canary — bind address + port. The agent
    /// spawns a tokio TcpListener on this socket; any accept()
    /// trips the canary (immediate close per §12 Q6 lock-in).
    Network { bind_addr: String, bind_port: u16 },
    /// Credential canary — same shape as File but the template
    /// family is REQUIRED (so the agent knows which `canary-
    /// templates/*.tmpl` to render).
    Credential { path: String, cred_family: String },
}

/// Discriminated union of every op-specific extra. The variant order
/// MUST track [`OperationCode`] (Unlock, Shutdown, …); a SignedPayload
/// whose `op` and `extra` variants disagree is well-formed at the
/// CBOR layer but considered semantically invalid by [`verify`] (see
/// `verify_rejects_op_extra_mismatch` for the regression test).
/// The operator overlays (`/etc/northnarrow/*.local`) the agent reads at
/// boot, as signed on the wire. Append-only discriminants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
#[repr(u8)]
pub enum OverlayKind {
    /// `fim-paths.local` — `+path` watches more, `-path` stops watching.
    FimPaths = 1,
    /// `process-comm-allowlist.local` — comms exempt from process rules.
    ProcessCommAllowlist = 2,
    /// `netflow-comm-allowlist.local` — comms exempt from network rules.
    NetflowCommAllowlist = 3,
    /// `netflow-blocklist.local` — IPs / CIDRs / domains to block.
    NetflowBlocklist = 4,
    /// `netflow-ja3-blocklist.local` — TLS fingerprints to block.
    NetflowJa3Blocklist = 5,
    /// `mass-write-carveout.local` — writers exempt from the mass-write arm.
    MassWriteCarveout = 6,
    /// `escalation-allow.local` — escalations the posture ladder accepts.
    EscalationAllow = 7,
    /// External audit ATP-001 / DEP-003: `combat-rules.v4`, the ruleset
    /// COMBAT isolates the host with. The shipped content needs no
    /// signature; any other content does.
    CombatRulesV4 = 8,
    /// `combat-rules.v6`, the IPv6 twin of [`Self::CombatRulesV4`].
    CombatRulesV6 = 9,
    /// `combat-allow.cidrs`, the management networks COMBAT does not cut.
    CombatAllow = 10,
    /// External audit DEC-005: `canary-readers.local` — programs that read
    /// whole trees by design (the operator's backup agent, `tar` or
    /// `rsync` if a backup runs them), on top of the built-in readers:
    /// their read of a File or Credential canary is recorded, not killed.
    CanaryReaders = 11,
    /// Lab PR 222: `cow-guard.local` — the copy-on-first-write guard's
    /// configuration (scopes, budgets, trusted writers, auto-restore). Off
    /// without it: a signed file turns the guard on.
    CowGuard = 12,
    /// Lab PR 223 (EXPERIMENTAL): `execq-hashes.local` — the exec
    /// quarantine's SHA-256 block and allow lists (`block <sha256> [label]`,
    /// `allow <sha256> [label]`), handed to the confined scanner.
    ExecqHashes = 13,
    /// Lab PR 226 (EXPERIMENTAL): `exec-policy.local` — the exec policy's
    /// table over a built-in profile (`exec <class> <tier> <action>`,
    /// `audit <class>`, `preload <tier> <action>`, `map <class> <tier>
    /// <action>`, `exempt <path> [classes]`, `profile server|desktop`).
    ExecPolicy = 14,
    /// Lab PR 236: `rule-policy.local` — the per-rule response policy
    /// (`enforce|alert|audit|off <rule>`, `exempt <rule> uid|exe|cgroup|unit
    /// …`, `combat-without-corroboration NN-L-IMP-001`). Without it every
    /// rule keeps its built-in response, the held kills held.
    RulePolicy = 15,
    /// Lot 275: `nodns-allow.local` — the addresses and CIDR blocks
    /// NN-L-NET-028 ("no DNS, no connect") does not judge (a mirror, an
    /// NTP server, a peer configured by address), one a line.
    NoDnsAllow = 16,
    /// Lot 276: `export.local` — the export's configuration (its chains,
    /// its JSONL file sink, its syslog-over-TLS receiver and the CA it
    /// pins). Off without it: a signed file turns the export on.
    Export = 17,
    /// Lot 341 (alpha 2/4): `profile.local` — the response profile
    /// (`profile = alpha|enforcing`). The only way to switch an installed
    /// agent between observe-only and enforcing; applies at its next start.
    Profile = 18,
}

impl OverlayKind {
    pub const ALL: [OverlayKind; 18] = [
        OverlayKind::FimPaths,
        OverlayKind::ProcessCommAllowlist,
        OverlayKind::NetflowCommAllowlist,
        OverlayKind::NetflowBlocklist,
        OverlayKind::NetflowJa3Blocklist,
        OverlayKind::MassWriteCarveout,
        OverlayKind::EscalationAllow,
        OverlayKind::CombatRulesV4,
        OverlayKind::CombatRulesV6,
        OverlayKind::CombatAllow,
        OverlayKind::CanaryReaders,
        OverlayKind::CowGuard,
        OverlayKind::ExecqHashes,
        OverlayKind::ExecPolicy,
        OverlayKind::RulePolicy,
        OverlayKind::NoDnsAllow,
        OverlayKind::Export,
        OverlayKind::Profile,
    ];

    /// CLI / log keyword (`nn-admin config overlay set <keyword>`).
    pub fn keyword(self) -> &'static str {
        match self {
            OverlayKind::FimPaths => "fim-paths",
            OverlayKind::ProcessCommAllowlist => "process-comm-allowlist",
            OverlayKind::NetflowCommAllowlist => "netflow-comm-allowlist",
            OverlayKind::NetflowBlocklist => "netflow-blocklist",
            OverlayKind::NetflowJa3Blocklist => "netflow-ja3-blocklist",
            OverlayKind::MassWriteCarveout => "mass-write-carveout",
            OverlayKind::EscalationAllow => "escalation-allow",
            OverlayKind::CombatRulesV4 => "combat-rules-v4",
            OverlayKind::CombatRulesV6 => "combat-rules-v6",
            OverlayKind::CombatAllow => "combat-allow",
            OverlayKind::CanaryReaders => "canary-readers",
            OverlayKind::CowGuard => "cow-guard",
            OverlayKind::ExecqHashes => "execq-hashes",
            OverlayKind::ExecPolicy => "exec-policy",
            OverlayKind::RulePolicy => "rule-policy",
            OverlayKind::NoDnsAllow => "nodns-allow",
            OverlayKind::Export => "export",
            OverlayKind::Profile => "profile",
        }
    }

    /// Default file name in `/etc/northnarrow`.
    pub fn file_name(self) -> String {
        match self {
            OverlayKind::CombatRulesV4 => "combat-rules.v4".to_string(),
            OverlayKind::CombatRulesV6 => "combat-rules.v6".to_string(),
            OverlayKind::CombatAllow => "combat-allow.cidrs".to_string(),
            _ => format!("{}.local", self.keyword()),
        }
    }

    /// The kind named by its keyword or by its file name.
    pub fn from_keyword(s: &str) -> Option<Self> {
        let s = s.trim();
        OverlayKind::ALL
            .into_iter()
            .find(|k| k.file_name() == s)
            .or_else(|| {
                let s = s.trim_end_matches(".local");
                OverlayKind::ALL.into_iter().find(|k| k.keyword() == s)
            })
    }
}

impl From<OverlayKind> for u8 {
    fn from(k: OverlayKind) -> Self {
        k as u8
    }
}

impl TryFrom<u8> for OverlayKind {
    type Error = SignedPayloadError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::FimPaths),
            2 => Ok(Self::ProcessCommAllowlist),
            3 => Ok(Self::NetflowCommAllowlist),
            4 => Ok(Self::NetflowBlocklist),
            5 => Ok(Self::NetflowJa3Blocklist),
            6 => Ok(Self::MassWriteCarveout),
            7 => Ok(Self::EscalationAllow),
            8 => Ok(Self::CombatRulesV4),
            9 => Ok(Self::CombatRulesV6),
            10 => Ok(Self::CombatAllow),
            11 => Ok(Self::CanaryReaders),
            12 => Ok(Self::CowGuard),
            13 => Ok(Self::ExecqHashes),
            14 => Ok(Self::ExecPolicy),
            15 => Ok(Self::RulePolicy),
            16 => Ok(Self::NoDnsAllow),
            17 => Ok(Self::Export),
            18 => Ok(Self::Profile),
            other => Err(SignedPayloadError::UnknownOverlayKind(other)),
        }
    }
}

/// Op-specific signed-scope fields for [`OperationCode::ConfigOverlaySet`]:
/// which overlay, and the SHA-256 and length of its exact content. The
/// content itself travels next to the payload (online request) or sits in
/// the overlay file (stored signature); both are bound by `sha256`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigOverlaySetExtra {
    pub kind: OverlayKind,
    pub sha256: [u8; 32],
    pub len: u32,
}

/// Op-specific signed-scope fields for [`OperationCode::ResponseStatus`].
/// Empty, like [`FimStatusExtra`]: the response carries the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResponseStatusExtra {}

/// Op-specific signed-scope fields for [`OperationCode::ResponseRelease`]:
/// the pid to release. The agent releases it only if its containment
/// record names that pid, and checks the process start time from the
/// record so a recycled pid is never touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseReleaseExtra {
    pub pid: u32,
}

/// Op-specific signed-scope fields for [`OperationCode::ResponseRestore`]:
/// the vault entry (32 hex digits) and an optional absolute destination.
/// `None` restores to the path the file was taken from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseRestoreExtra {
    pub vault_id: String,
    pub to: Option<String>,
}

/// Op-specific signed-scope fields for [`OperationCode::TelemetryStatus`].
/// Empty, like [`ResponseStatusExtra`]: the response carries the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TelemetryStatusExtra {}

/// Op-specific signed-scope fields for
/// [`OperationCode::RemediateRansomware`]: the process whose tree is undone
/// (its writes and its descendants'), and/or the copies taken at or after
/// `since_unix` (seconds); at least one of the two. `dry_run`: report the
/// plan, change nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediateRansomwareExtra {
    pub pid: Option<u32>,
    pub since_unix: Option<u64>,
    pub dry_run: bool,
}

/// Op-specific signed-scope fields for
/// [`OperationCode::IntegrityAcknowledge`] (lot 379): the newest audit row
/// the acknowledgement covers (0-based, as `nn-admin status` names each held
/// finding's), and the operator's note (at most
/// [`INTEGRITY_ACK_NOTE_MAX`] bytes, recorded in the row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityAcknowledgeExtra {
    pub through_row: u64,
    pub note: String,
}

/// Lot 379: the longest note an integrity acknowledgement carries (bytes).
pub const INTEGRITY_ACK_NOTE_MAX: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationExtra {
    Unlock(UnlockExtra),
    Shutdown(ShutdownExtra),
    ForcePosture(ForcePostureExtra),
    RotateKeysAdd(RotateKeysAddExtra),
    RotateKeysRevoke(RotateKeysRevokeExtra),
    AuditRead(AuditReadExtra),
    /// Tappa 9 (C1). Pairs with [`OperationCode::FimBaseline`].
    FimBaseline(FimBaselineExtra),
    /// Tappa 9 (C1). Pairs with [`OperationCode::FimReport`].
    FimReport(FimReportExtra),
    /// Tappa 9 (C7). Pairs with [`OperationCode::FimStatus`].
    FimStatus(FimStatusExtra),
    /// Tappa 9.5 (K1). Pairs with [`OperationCode::CanaryDeploy`].
    CanaryDeploy(CanaryDeployExtra),
    /// Tappa 9.5 (K1). Pairs with [`OperationCode::CanaryList`].
    CanaryList(CanaryListExtra),
    /// Tappa 9.5 (K1). Pairs with [`OperationCode::CanaryBurn`].
    CanaryBurn(CanaryBurnExtra),
    /// Tappa 9.5 (K1). Pairs with [`OperationCode::CanaryRefresh`].
    CanaryRefresh(CanaryRefreshExtra),
    /// Tappa 10 (N1). Pairs with [`OperationCode::NetFlows`].
    NetFlows(NetFlowsExtra),
    /// Tappa 10 (N1). Pairs with [`OperationCode::NetListeners`].
    NetListeners(NetListenersExtra),
    /// Tappa 10 (N1). Pairs with [`OperationCode::NetResolve`].
    NetResolve(NetResolveExtra),
    /// Tappa 10 (N1). Pairs with [`OperationCode::NetFingerprint`].
    NetFingerprint(NetFingerprintExtra),
    /// FIM-009 self-upgrade (§15.1). Pairs with
    /// [`OperationCode::TrustedInstallerGrant`].
    TrustedInstallerGrant(TrustedInstallerGrantExtra),
    /// Tappa 9.0.b. Pairs with [`OperationCode::Detections`].
    Detections(DetectionsExtra),
    /// Tappa 9.0.c. Pairs with [`OperationCode::DetectionSetStatus`].
    DetectionSetStatus(DetectionSetStatusExtra),
    ConfigOverlaySet(ConfigOverlaySetExtra),
    /// External audit CMB-016. Pairs with [`OperationCode::ResponseStatus`].
    ResponseStatus(ResponseStatusExtra),
    /// External audit CMB-016. Pairs with [`OperationCode::ResponseRelease`].
    ResponseRelease(ResponseReleaseExtra),
    /// External audit CMB-016. Pairs with [`OperationCode::ResponseRestore`].
    ResponseRestore(ResponseRestoreExtra),
    /// External audit ASK-009 (lab PR 213). Pairs with
    /// [`OperationCode::TelemetryStatus`].
    TelemetryStatus(TelemetryStatusExtra),
    /// Lab PR 222. Pairs with [`OperationCode::RemediateRansomware`].
    RemediateRansomware(RemediateRansomwareExtra),
    /// Lot 379. Pairs with [`OperationCode::IntegrityAcknowledge`].
    IntegrityAcknowledge(IntegrityAcknowledgeExtra),
    /// Lot 2.1 (S2 scaffold). Pairs with
    /// [`OperationCode::TrustedInstallerTreeGrant`].
    TrustedInstallerTreeGrant(TrustedInstallerTreeGrantExtra),
}

impl OperationExtra {
    /// The [`OperationCode`] that this extra variant is paired with.
    /// Used by [`verify`] to enforce the op/extra invariant before
    /// running the Ed25519 check.
    pub fn op_code(&self) -> OperationCode {
        match self {
            OperationExtra::Unlock(_) => OperationCode::Unlock,
            OperationExtra::Shutdown(_) => OperationCode::Shutdown,
            OperationExtra::ForcePosture(_) => OperationCode::ForcePosture,
            OperationExtra::RotateKeysAdd(_) => OperationCode::RotateKeysAdd,
            OperationExtra::RotateKeysRevoke(_) => OperationCode::RotateKeysRevoke,
            OperationExtra::AuditRead(_) => OperationCode::AuditRead,
            OperationExtra::FimBaseline(_) => OperationCode::FimBaseline,
            OperationExtra::FimReport(_) => OperationCode::FimReport,
            OperationExtra::FimStatus(_) => OperationCode::FimStatus,
            OperationExtra::CanaryDeploy(_) => OperationCode::CanaryDeploy,
            OperationExtra::CanaryList(_) => OperationCode::CanaryList,
            OperationExtra::CanaryBurn(_) => OperationCode::CanaryBurn,
            OperationExtra::CanaryRefresh(_) => OperationCode::CanaryRefresh,
            OperationExtra::NetFlows(_) => OperationCode::NetFlows,
            OperationExtra::NetListeners(_) => OperationCode::NetListeners,
            OperationExtra::NetResolve(_) => OperationCode::NetResolve,
            OperationExtra::NetFingerprint(_) => OperationCode::NetFingerprint,
            OperationExtra::TrustedInstallerGrant(_) => OperationCode::TrustedInstallerGrant,
            OperationExtra::Detections(_) => OperationCode::Detections,
            OperationExtra::DetectionSetStatus(_) => OperationCode::DetectionSetStatus,
            OperationExtra::ConfigOverlaySet(_) => OperationCode::ConfigOverlaySet,
            OperationExtra::ResponseStatus(_) => OperationCode::ResponseStatus,
            OperationExtra::ResponseRelease(_) => OperationCode::ResponseRelease,
            OperationExtra::ResponseRestore(_) => OperationCode::ResponseRestore,
            OperationExtra::TelemetryStatus(_) => OperationCode::TelemetryStatus,
            OperationExtra::RemediateRansomware(_) => OperationCode::RemediateRansomware,
            OperationExtra::IntegrityAcknowledge(_) => OperationCode::IntegrityAcknowledge,
            OperationExtra::TrustedInstallerTreeGrant(_) => {
                OperationCode::TrustedInstallerTreeGrant
            }
        }
    }
}

/// The full signed-scope value. Re-serialised locally by [`verify`]
/// before re-hashing, so the wire bytes for `extra`/`op`/etc. cannot
/// be tweaked to slip an alternative CBOR encoding past the
/// signature check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPayload {
    pub op: OperationCode,
    pub nonce: [u8; 32],
    pub ts: u64,
    pub agent_id: [u8; 16],
    pub extra: OperationExtra,
}

/// Errors from the [`SignedPayload`] sign/verify path. Surfaced
/// distinctly so the dispatcher in A7 can map them to the
/// `AdminResult` variants in design §6.6.
#[derive(Debug)]
pub enum SignedPayloadError {
    /// CBOR (de)serialisation failed. In practice this only fires
    /// in [`verify`] when the local re-serialise path encounters a
    /// `serde` impl bug — well-formed payloads built via the public
    /// constructors should never trip it.
    Cbor(String),
    /// Ed25519 signature verification rejected the bytes.
    InvalidSignature,
    /// [`SignedPayload::op`] and [`OperationExtra`]'s variant tag
    /// disagree. The CBOR layer cannot enforce this on its own
    /// (both fields independently round-trip), so [`verify`] checks
    /// it explicitly.
    OperationExtraMismatch {
        op: OperationCode,
        extra_op: OperationCode,
    },
    /// External audit AUT-001: a well-formed payload for another
    /// operation than the one the verifier expects ([`check_op`]).
    UnexpectedOperation {
        expected: OperationCode,
        got: OperationCode,
    },
    /// A peer wire byte did not match any known [`OperationCode`]
    /// discriminant. Bubbles up out of `OperationCode::try_from`
    /// during `serde` deserialisation.
    UnknownOperationCode(u8),
    /// A peer wire byte did not match any known [`Role`]
    /// discriminant.
    UnknownRole(u8),
    /// A peer wire byte did not match any known
    /// [`CanaryTypeWire`] discriminant. Bubbles up out of
    /// `CanaryTypeWire::try_from` during `serde` deserialisation.
    UnknownCanaryType(u8),
    /// A peer wire byte did not match any known [`OverlayKind`].
    UnknownOverlayKind(u8),
}

impl core::fmt::Display for SignedPayloadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cbor(e) => write!(f, "CBOR (de)serialisation failed: {e}"),
            Self::InvalidSignature => write!(f, "Ed25519 signature verification failed"),
            Self::OperationExtraMismatch { op, extra_op } => write!(
                f,
                "op/extra mismatch: payload.op={op:?} but extra is for {extra_op:?}"
            ),
            Self::UnexpectedOperation { expected, got } => {
                write!(f, "payload is for {got:?}, expected {expected:?}")
            }
            Self::UnknownOperationCode(v) => write!(f, "unknown operation code {v}"),
            Self::UnknownRole(v) => write!(f, "unknown role {v}"),
            Self::UnknownCanaryType(v) => write!(f, "unknown canary type {v}"),
            Self::UnknownOverlayKind(v) => write!(f, "unknown overlay kind {v}"),
        }
    }
}

impl std::error::Error for SignedPayloadError {}

/// Build the 64-byte SHA-512 digest that the Ed25519 key signs.
/// Caller-facing helper for unit tests and for the off-host
/// `nn-admin audit verify` path; production sign/verify go through
/// [`sign`] / [`verify`].
pub fn signing_digest(
    payload: &SignedPayload,
) -> Result<[u8; SIGNING_DIGEST_LEN], SignedPayloadError> {
    let cbor = encode_cbor(payload)?;
    let mut h = Sha512::new();
    h.update(SIGNED_PAYLOAD_DOMAIN_SEP);
    h.update(&cbor);
    let out = h.finalize();
    let mut digest = [0u8; SIGNING_DIGEST_LEN];
    digest.copy_from_slice(&out);
    Ok(digest)
}

/// CBOR-encode `payload` for hashing / wire transport. Centralised so
/// every caller produces the same byte sequence for the same Rust
/// value — that determinism is exactly what makes
/// `signing_digest(payload)` reproducible across the client and the
/// server. See `cbor_encoding_is_deterministic` for the regression
/// anchor.
pub fn encode_cbor(payload: &SignedPayload) -> Result<Vec<u8>, SignedPayloadError> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(payload, &mut buf)
        .map_err(|e| SignedPayloadError::Cbor(alloc::format!("encode: {e}")))?;
    Ok(buf)
}

/// CBOR-decode bytes back into a [`SignedPayload`]. Used by the
/// `nn-admin audit verify` flow and by future v1 dispatcher work.
pub fn decode_cbor(buf: &[u8]) -> Result<SignedPayload, SignedPayloadError> {
    ciborium::de::from_reader(buf)
        .map_err(|e| SignedPayloadError::Cbor(alloc::format!("decode: {e}")))
}

/// Produce a 64-byte Ed25519 signature over the
/// [`SIGNED_PAYLOAD_DOMAIN_SEP`]-separated SHA-512 digest of
/// `payload`. The caller is responsible for transmitting both the
/// payload and the signature; the server reconstructs `payload`,
/// re-runs [`signing_digest`], and calls [`verify`].
pub fn sign(
    payload: &SignedPayload,
    signing_key: &SigningKey,
) -> Result<[u8; SIGNATURE_LENGTH], SignedPayloadError> {
    let digest = signing_digest(payload)?;
    let sig: Signature = signing_key.sign(&digest);
    Ok(sig.to_bytes())
}

/// External audit AUT-001: the one check of a payload's operation, run by
/// every verifier before any signature work. `payload.op` must agree with
/// the `extra` variant ([`OperationExtraMismatch`] — the CBOR layer
/// round-trips both independently, so a hand-built payload can pair a
/// `Shutdown` op with an `Unlock` extra, and a dispatcher reading the
/// extra would then act on fields nobody meant for it) and be `expected`,
/// the operation of the request it came in ([`UnexpectedOperation`]).
/// [`verify`], which has no expected operation, checks the first alone.
///
/// [`OperationExtraMismatch`]: SignedPayloadError::OperationExtraMismatch
/// [`UnexpectedOperation`]: SignedPayloadError::UnexpectedOperation
pub fn check_op(
    payload: &SignedPayload,
    expected: OperationCode,
) -> Result<(), SignedPayloadError> {
    let extra_op = payload.extra.op_code();
    if payload.op != extra_op {
        return Err(SignedPayloadError::OperationExtraMismatch {
            op: payload.op,
            extra_op,
        });
    }
    if payload.op != expected {
        return Err(SignedPayloadError::UnexpectedOperation {
            expected,
            got: payload.op,
        });
    }
    Ok(())
}

/// Verify `signature` against `payload` under `verifying_key`.
///
/// The verification re-serialises `payload` locally and re-hashes
/// before calling `ed25519-dalek`'s `verify_strict` — so a peer
/// cannot alter the wire bytes between hashing and Ed25519 without
/// breaking the signature. The op/extra invariant ([`check_op`]) is
/// checked first because a mismatch indicates malformed input regardless
/// of the signature outcome and surfaces a more actionable error.
pub fn verify(
    payload: &SignedPayload,
    signature: &[u8; SIGNATURE_LENGTH],
    verifying_key: &VerifyingKey,
) -> Result<(), SignedPayloadError> {
    check_op(payload, payload.op)?;
    let digest = signing_digest(payload)?;
    let sig = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(&digest, &sig)
        .map_err(|_| SignedPayloadError::InvalidSignature)
}

/// Cheap constructor: build an `UnlockExtra`-carrying payload from
/// the four shared fields. Mirror constructors for the other ops can
/// be added when their consuming commits (A7+) need them.
impl SignedPayload {
    pub fn new_unlock(nonce: [u8; 32], ts: u64, agent_id: [u8; 16]) -> Self {
        Self {
            op: OperationCode::Unlock,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::Unlock(UnlockExtra {}),
        }
    }

    pub fn new_shutdown(nonce: [u8; 32], ts: u64, agent_id: [u8; 16], grace_secs: u32) -> Self {
        Self {
            op: OperationCode::Shutdown,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::Shutdown(ShutdownExtra { grace_secs }),
        }
    }

    pub fn new_force_posture(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        target: PostureKind,
    ) -> Self {
        Self {
            op: OperationCode::ForcePosture,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::ForcePosture(ForcePostureExtra { target }),
        }
    }

    pub fn new_rotate_keys_add(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        new_pubkey: [u8; 32],
        roles: Vec<Role>,
    ) -> Self {
        Self {
            op: OperationCode::RotateKeysAdd,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::RotateKeysAdd(RotateKeysAddExtra { new_pubkey, roles }),
        }
    }

    pub fn new_rotate_keys_revoke(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        fingerprint: [u8; 4],
    ) -> Self {
        Self {
            op: OperationCode::RotateKeysRevoke,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::RotateKeysRevoke(RotateKeysRevokeExtra { fingerprint }),
        }
    }

    pub fn new_audit_read(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        since_unix_ts: Option<u64>,
    ) -> Self {
        Self {
            op: OperationCode::AuditRead,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::AuditRead(AuditReadExtra { since_unix_ts }),
        }
    }

    /// Tappa 9 (C1) — `fim baseline` signed payload constructor.
    /// The `FimBaselineExtra` is empty today (default-construct) —
    /// the agent rebaselines every path in WATCHED_PATHS. Future
    /// fields could narrow to a single path; kept as a constructor
    /// rather than an `extra` parameter so the call-site shape
    /// matches the other ops.
    pub fn new_fim_baseline(nonce: [u8; 32], ts: u64, agent_id: [u8; 16]) -> Self {
        Self {
            op: OperationCode::FimBaseline,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::FimBaseline(FimBaselineExtra {}),
        }
    }

    /// Tappa 9 (C1) — `fim report` signed payload constructor.
    /// `since_unix_ts` filters the streamed drift log; `None`
    /// means "from genesis." Mirrors [`Self::new_audit_read`].
    pub fn new_fim_report(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        since_unix_ts: Option<u64>,
    ) -> Self {
        Self {
            op: OperationCode::FimReport,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::FimReport(FimReportExtra { since_unix_ts }),
        }
    }

    /// Tappa 9 (C7) — `fim status` signed payload constructor.
    /// Read-only op surfacing the in-process FIM state snapshot;
    /// extra is empty since the response carries the entire
    /// snapshot.
    pub fn new_fim_status(nonce: [u8; 32], ts: u64, agent_id: [u8; 16]) -> Self {
        Self {
            op: OperationCode::FimStatus,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::FimStatus(FimStatusExtra {}),
        }
    }

    /// Tappa 9.5 (K1) — `canary deploy` signed payload
    /// constructor. The `name` + `canary_type` + `deployment`
    /// triple is bound into the signature scope so the operator's
    /// approved deployment intent is what the agent persists.
    pub fn new_canary_deploy(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        name: String,
        canary_type: CanaryTypeWire,
        deployment: CanaryDeploymentWire,
    ) -> Self {
        Self {
            op: OperationCode::CanaryDeploy,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::CanaryDeploy(CanaryDeployExtra {
                name,
                canary_type,
                deployment,
            }),
        }
    }

    /// Tappa 9.5 (K1) — `canary list` signed payload constructor.
    /// Read-only op; extra empty since response carries the
    /// chained registry JSONL body. Authorised by
    /// `Role::CanaryRead`.
    pub fn new_canary_list(nonce: [u8; 32], ts: u64, agent_id: [u8; 16]) -> Self {
        Self {
            op: OperationCode::CanaryList,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::CanaryList(CanaryListExtra {}),
        }
    }

    /// Tappa 9.5 (K1) — `canary burn` signed payload constructor.
    /// `canary_id` is the per-canary stable ID the operator
    /// references; authorised by `Role::CanaryManage`.
    pub fn new_canary_burn(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        canary_id: String,
    ) -> Self {
        Self {
            op: OperationCode::CanaryBurn,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::CanaryBurn(CanaryBurnExtra { canary_id }),
        }
    }

    /// Tappa 9.5 (K1) — `canary refresh` signed payload
    /// constructor. Same `canary_id` shape as `new_canary_burn`;
    /// authorised by `Role::CanaryManage`.
    pub fn new_canary_refresh(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        canary_id: String,
    ) -> Self {
        Self {
            op: OperationCode::CanaryRefresh,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::CanaryRefresh(CanaryRefreshExtra { canary_id }),
        }
    }

    /// Tappa 10 (N1) — `net flows` signed payload constructor.
    /// `since_unix_ts` filters the streamed `netflow.jsonl` body;
    /// `None` means "from chain genesis." Authorised by
    /// `Role::NetRead`.
    pub fn new_net_flows(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        since_unix_ts: Option<u64>,
    ) -> Self {
        Self {
            op: OperationCode::NetFlows,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::NetFlows(NetFlowsExtra { since_unix_ts }),
        }
    }

    /// Tappa 10 (N1) — `net listeners` signed payload
    /// constructor. Empty extra (snapshot-style read). Authorised
    /// by `Role::NetRead`.
    pub fn new_net_listeners(nonce: [u8; 32], ts: u64, agent_id: [u8; 16]) -> Self {
        Self {
            op: OperationCode::NetListeners,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::NetListeners(NetListenersExtra {}),
        }
    }

    /// Tappa 10 (N1) — `net resolve` signed payload constructor.
    /// `ip` is the destination IP (v4 or v6, string form) the
    /// operator wants the DNS-cache QNAME for. Authorised by
    /// `Role::NetRead`.
    pub fn new_net_resolve(nonce: [u8; 32], ts: u64, agent_id: [u8; 16], ip: String) -> Self {
        Self {
            op: OperationCode::NetResolve,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::NetResolve(NetResolveExtra { ip }),
        }
    }

    /// Tappa 10 (N1) — `net fingerprint` signed payload
    /// constructor. `flow_id` is the 32-hex stable handle from
    /// `NetFlowEvent::flow_id`. Authorised by `Role::NetRead`.
    pub fn new_net_fingerprint(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        flow_id: String,
    ) -> Self {
        Self {
            op: OperationCode::NetFingerprint,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::NetFingerprint(NetFingerprintExtra { flow_id }),
        }
    }

    /// FIM-009 self-upgrade (§15.1) — build a trusted-installer grant
    /// payload. `window_secs` is the requested override TTL (the agent
    /// clamps it to its ceiling). Signed via [`sign`]; verified 1-of-N
    /// carrying [`Role::TrustedInstaller`].
    pub fn new_trusted_installer_grant(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        window_secs: u32,
    ) -> Self {
        Self {
            op: OperationCode::TrustedInstallerGrant,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::TrustedInstallerGrant(TrustedInstallerGrantExtra {
                window_secs,
            }),
        }
    }

    /// Lot 2.1 (S2 scaffold) — build a trusted-installer grant payload for
    /// the tree of `root_pid` started at `root_start_ticks` (see
    /// [`TrustedInstallerTreeGrantExtra`]). Signed via [`sign`]; verified
    /// 1-of-N carrying [`Role::TrustedInstaller`].
    pub fn new_trusted_installer_tree_grant(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        window_secs: u32,
        root_pid: u32,
        root_start_ticks: u64,
    ) -> Self {
        Self::new_trusted_installer_tree_grant_for(
            nonce,
            ts,
            agent_id,
            TrustedInstallerTreeGrantExtra {
                window_secs,
                root_pid,
                root_start_ticks,
                root_kind: TreeRootKind::WindowRun,
                interactive: false,
                script_sha256: [0; 32],
                accepted_foreign: Vec::new(),
                renew_generation: 0,
            },
        )
    }

    /// Lot 2.3b — a tree grant payload for `extra` (its root, the root's
    /// kind, the interactive mark, the script's digest).
    pub fn new_trusted_installer_tree_grant_for(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        extra: TrustedInstallerTreeGrantExtra,
    ) -> Self {
        Self {
            op: OperationCode::TrustedInstallerTreeGrant,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::TrustedInstallerTreeGrant(extra),
        }
    }

    /// Tappa 10.8 — `config overlay` signed payload: binds the overlay
    /// kind to the SHA-256 and length of its content. The nonce is the
    /// server challenge for the online `set`, or random for an offline
    /// `sign` (the boot check orders signatures by `ts`, not by nonce).
    pub fn new_config_overlay_set(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        kind: OverlayKind,
        sha256: [u8; 32],
        len: u32,
    ) -> Self {
        Self {
            op: OperationCode::ConfigOverlaySet,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::ConfigOverlaySet(ConfigOverlaySetExtra { kind, sha256, len }),
        }
    }

    /// Tappa 9.0.b — `detections` signed payload constructor. `limit`
    /// is the bounded "last N" cap (`0` ⇒ server default); the other
    /// arguments are optional filters (time bounds, severity floor,
    /// triage status, sensor, principal substring). Authorised by
    /// `Role::TelemetryRead`; verified 1-of-N (M=1).
    #[allow(clippy::too_many_arguments)]
    pub fn new_detections(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        limit: u32,
        since_unix_ts: Option<u64>,
        until_unix_ts: Option<u64>,
        min_severity: Option<String>,
        status: Option<String>,
        sensor: Option<String>,
        path: Option<String>,
    ) -> Self {
        Self {
            op: OperationCode::Detections,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::Detections(DetectionsExtra {
                limit,
                since_unix_ts,
                until_unix_ts,
                min_severity,
                status,
                sensor,
                path,
            }),
        }
    }

    /// Tappa 9.0.c — `detection-set-status` signed payload
    /// constructor. `id` is the target detection id, `new_status` the
    /// lowercase target status string (`acknowledged` / `investigating`
    /// / `resolved` / `false-positive`), `note` an optional triage
    /// note. Authorised by `Role::Triage`; verified 1-of-N (M=1).
    pub fn new_detection_set_status(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        id: u64,
        new_status: String,
        note: Option<String>,
    ) -> Self {
        Self {
            op: OperationCode::DetectionSetStatus,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::DetectionSetStatus(DetectionSetStatusExtra {
                id,
                new_status,
                note,
            }),
        }
    }

    /// External audit CMB-016 — `response status` signed payload
    /// constructor. Read-only; authorised by `Role::AuditRead`.
    pub fn new_response_status(nonce: [u8; 32], ts: u64, agent_id: [u8; 16]) -> Self {
        Self {
            op: OperationCode::ResponseStatus,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::ResponseStatus(ResponseStatusExtra {}),
        }
    }

    /// External audit CMB-016 — `response release` signed payload
    /// constructor. Authorised by `Role::ResponseManage`.
    pub fn new_response_release(nonce: [u8; 32], ts: u64, agent_id: [u8; 16], pid: u32) -> Self {
        Self {
            op: OperationCode::ResponseRelease,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::ResponseRelease(ResponseReleaseExtra { pid }),
        }
    }

    /// External audit CMB-016 — `response restore` signed payload
    /// constructor. Authorised by `Role::ResponseManage`.
    pub fn new_response_restore(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        vault_id: String,
        to: Option<String>,
    ) -> Self {
        Self {
            op: OperationCode::ResponseRestore,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::ResponseRestore(ResponseRestoreExtra { vault_id, to }),
        }
    }

    /// External audit ASK-009 (lab PR 213) — `status --key` /
    /// `net status --key` signed payload constructor. Read-only;
    /// authorised by `Role::AuditRead` or `Role::TelemetryRead`.
    pub fn new_telemetry_status(nonce: [u8; 32], ts: u64, agent_id: [u8; 16]) -> Self {
        Self {
            op: OperationCode::TelemetryStatus,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::TelemetryStatus(TelemetryStatusExtra {}),
        }
    }

    /// Lab PR 222 — `remediate ransomware` signed payload constructor.
    /// Authorised by `Role::ResponseManage`.
    pub fn new_remediate_ransomware(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        pid: Option<u32>,
        since_unix: Option<u64>,
        dry_run: bool,
    ) -> Self {
        Self {
            op: OperationCode::RemediateRansomware,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::RemediateRansomware(RemediateRansomwareExtra {
                pid,
                since_unix,
                dry_run,
            }),
        }
    }

    /// Lot 379 — `integrity acknowledge` signed payload constructor.
    /// Authorised by `Role::Triage` or `Role::ConfigManage`.
    pub fn new_integrity_acknowledge(
        nonce: [u8; 32],
        ts: u64,
        agent_id: [u8; 16],
        through_row: u64,
        note: String,
    ) -> Self {
        Self {
            op: OperationCode::IntegrityAcknowledge,
            nonce,
            ts,
            agent_id,
            extra: OperationExtra::IntegrityAcknowledge(IntegrityAcknowledgeExtra {
                through_row,
                note,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    /// Deterministic keypair: the same bytes every run, so test
    /// failures are reproducible without an `OsRng` dep in `common`.
    fn fixed_keypair() -> (SigningKey, VerifyingKey) {
        let signing = SigningKey::from_bytes(&[0x42; 32]);
        let verifying = signing.verifying_key();
        (signing, verifying)
    }

    fn nonce() -> [u8; 32] {
        [0xAB; 32]
    }
    fn agent_id() -> [u8; 16] {
        [0xCD; 16]
    }
    const TS: u64 = 1_710_000_000;

    /// Helper: build one [`SignedPayload`] per [`OperationCode`] so
    /// each test can iterate over all operations in one place.
    /// Tappa 9 (C1) grew the array from 6 to 8 with `FimBaseline`
    /// and `FimReport`; Tappa 9 (C7) added `FimStatus`; Tappa 9.5
    /// (K1) added the four canary ops (Deploy / List / Burn /
    /// Refresh) bringing it to 13. Tappa 10 (N1) added the four
    /// network ops (NetFlows / NetListeners / NetResolve /
    /// NetFingerprint) bringing it to 17 — every existing test
    /// that iterates over this array (sign+verify round-trip,
    /// CBOR-determinism) silently picks up the Net* ops. Tappa
    /// 9.0.b added `TrustedInstallerGrant` (previously omitted) +
    /// `Detections`, bringing it to 19. Tappa 9.0.c added
    /// `DetectionSetStatus`, bringing it to 20. External audit CMB-016
    /// added the three response ops (ConfigOverlaySet has its own test).
    fn one_payload_per_op() -> [SignedPayload; 26] {
        [
            SignedPayload::new_unlock(nonce(), TS, agent_id()),
            SignedPayload::new_shutdown(nonce(), TS, agent_id(), 30),
            SignedPayload::new_force_posture(nonce(), TS, agent_id(), PostureKind::Alerted),
            SignedPayload::new_rotate_keys_add(
                nonce(),
                TS,
                agent_id(),
                [0x77; 32],
                vec![Role::Unlock, Role::AuditRead],
            ),
            SignedPayload::new_rotate_keys_revoke(
                nonce(),
                TS,
                agent_id(),
                [0x11, 0x22, 0x33, 0x44],
            ),
            SignedPayload::new_audit_read(nonce(), TS, agent_id(), Some(1_700_000_000)),
            SignedPayload::new_fim_baseline(nonce(), TS, agent_id()),
            SignedPayload::new_fim_report(nonce(), TS, agent_id(), Some(1_700_000_000)),
            SignedPayload::new_fim_status(nonce(), TS, agent_id()),
            SignedPayload::new_canary_deploy(
                nonce(),
                TS,
                agent_id(),
                "test_file_canary".to_string(),
                CanaryTypeWire::File,
                CanaryDeploymentWire::File {
                    path: "/tmp/canary".to_string(),
                    template: None,
                },
            ),
            SignedPayload::new_canary_list(nonce(), TS, agent_id()),
            SignedPayload::new_canary_burn(nonce(), TS, agent_id(), "abc123def456".to_string()),
            SignedPayload::new_canary_refresh(nonce(), TS, agent_id(), "abc123def456".to_string()),
            SignedPayload::new_net_flows(nonce(), TS, agent_id(), Some(1_700_000_000)),
            SignedPayload::new_net_listeners(nonce(), TS, agent_id()),
            SignedPayload::new_net_resolve(nonce(), TS, agent_id(), "1.2.3.4".to_string()),
            SignedPayload::new_net_fingerprint(
                nonce(),
                TS,
                agent_id(),
                "9f3c1a2b4d5e6f70a1b2c3d4e5f60718".to_string(),
            ),
            SignedPayload::new_trusted_installer_grant(nonce(), TS, agent_id(), 120),
            SignedPayload::new_detections(
                nonce(),
                TS,
                agent_id(),
                50,
                Some(1_700_000_000),
                Some(1_710_000_000),
                Some("high".to_string()),
                Some("open".to_string()),
                Some("network".to_string()),
                Some("curl".to_string()),
            ),
            SignedPayload::new_detection_set_status(
                nonce(),
                TS,
                agent_id(),
                42,
                "investigating".to_string(),
                Some("paging the on-call".to_string()),
            ),
            SignedPayload::new_response_status(nonce(), TS, agent_id()),
            SignedPayload::new_response_release(nonce(), TS, agent_id(), 4242),
            SignedPayload::new_response_restore(
                nonce(),
                TS,
                agent_id(),
                "0123456789abcdef0123456789abcdef".to_string(),
                Some("/tmp/restored".to_string()),
            ),
            SignedPayload::new_telemetry_status(nonce(), TS, agent_id()),
            SignedPayload::new_remediate_ransomware(
                nonce(),
                TS,
                agent_id(),
                Some(4242),
                Some(TS - 3600),
                true,
            ),
            // lot 2.1 (S2 scaffold)
            SignedPayload::new_trusted_installer_tree_grant(
                nonce(),
                TS,
                agent_id(),
                300,
                4242,
                123_456,
            ),
        ]
    }

    // ── A2 required tests ──────────────────────────────────────────

    /// Required A2 test 1 (covers "one per op"): sign + verify
    /// round-trip for every [`OperationCode`]. Proves the typed
    /// constructors agree with the op/extra invariant and the
    /// digest/signature pipeline.
    #[test]
    fn sign_and_verify_round_trip_for_every_operation_code() {
        let (signing, verifying) = fixed_keypair();
        for payload in one_payload_per_op() {
            let sig = sign(&payload, &signing).expect("sign");
            verify(&payload, &sig, &verifying).expect("verify");
        }
    }

    /// Lot 2.1 (S2 scaffold): the tree grant's root is inside the signed
    /// scope — a signature over one root does not open the window of
    /// another process, nor of the same pid started later, nor for longer —
    /// and the tree grant is no plain grant.
    #[test]
    fn the_tree_grant_s_root_is_signed() {
        let (signing, verifying) = fixed_keypair();
        let original =
            SignedPayload::new_trusted_installer_tree_grant(nonce(), TS, agent_id(), 300, 4242, 99);
        let sig = sign(&original, &signing).expect("sign");
        verify(&original, &sig, &verifying).expect("baseline verify");
        let tampered = |f: fn(&mut TrustedInstallerTreeGrantExtra)| {
            let mut p = original.clone();
            // a fixed message: the payload is never printed (CodeQL
            // `rust/cleartext-logging` reads a grant as a secret)
            match &mut p.extra {
                OperationExtra::TrustedInstallerTreeGrant(e) => f(e),
                _ => panic!("not the tree grant's extra"),
            }
            p
        };
        for p in [
            tampered(|e| e.root_pid = 1),
            tampered(|e| e.root_start_ticks += 1),
            tampered(|e| e.window_secs = 600),
            // lot 2.3b: the root's kind, the interactive mark and the
            // script's digest are signed too
            tampered(|e| e.root_kind = TreeRootKind::PackageManager),
            tampered(|e| e.interactive = true),
            tampered(|e| e.script_sha256[0] ^= 1),
            tampered(|e| e.accepted_foreign.push([7; 32])),
        ] {
            assert!(matches!(
                verify(&p, &sig, &verifying),
                Err(SignedPayloadError::InvalidSignature)
            ));
        }
        let mut plain = original.clone();
        plain.op = OperationCode::TrustedInstallerGrant;
        assert!(matches!(
            verify(&plain, &sig, &verifying),
            Err(SignedPayloadError::OperationExtraMismatch { .. })
        ));
    }

    /// Required A2 test 2 (covers "tamper-detection"): mutating ANY
    /// shared field of the payload after signing must break
    /// verification. Exercises four representative mutations per op
    /// (nonce, ts, agent_id, op) — the op mutation is the most
    /// interesting because it's also what cross-op replay would do.
    #[test]
    fn verify_rejects_tampered_payload_fields() {
        let (signing, verifying) = fixed_keypair();
        let original = SignedPayload::new_shutdown(nonce(), TS, agent_id(), 30);
        let sig = sign(&original, &signing).expect("sign");

        // Sanity: untouched payload verifies.
        verify(&original, &sig, &verifying).expect("baseline verify");

        // Flip nonce.
        let mut bad_nonce = original.clone();
        bad_nonce.nonce[0] ^= 0x01;
        assert!(matches!(
            verify(&bad_nonce, &sig, &verifying),
            Err(SignedPayloadError::InvalidSignature)
        ));

        // Bump ts.
        let mut bad_ts = original.clone();
        bad_ts.ts = bad_ts.ts.wrapping_add(1);
        assert!(matches!(
            verify(&bad_ts, &sig, &verifying),
            Err(SignedPayloadError::InvalidSignature)
        ));

        // Replace agent_id (different host).
        let mut bad_agent = original.clone();
        bad_agent.agent_id[0] ^= 0xFF;
        assert!(matches!(
            verify(&bad_agent, &sig, &verifying),
            Err(SignedPayloadError::InvalidSignature)
        ));

        // Cross-op replay: change the op tag while keeping the same
        // extra. The op/extra invariant trips FIRST, surfacing the
        // mismatch — and the signature would also reject it after,
        // but the explicit mismatch error is the more actionable
        // signal for the dispatcher.
        let mut bad_op = original.clone();
        bad_op.op = OperationCode::Unlock;
        match verify(&bad_op, &sig, &verifying) {
            Err(SignedPayloadError::OperationExtraMismatch { op, extra_op }) => {
                assert_eq!(op, OperationCode::Unlock);
                assert_eq!(extra_op, OperationCode::Shutdown);
            }
            other => panic!("expected OperationExtraMismatch, got {other:?}"),
        }
    }

    /// Required A2 test 3 (covers "tamper-detection" via signature
    /// bytes): flipping ANY bit of the signature must break verify.
    /// Tests the boundary bytes (0, mid, last) so a regression that
    /// only checked a prefix would catch.
    #[test]
    fn verify_rejects_tampered_signature_bytes() {
        let (signing, verifying) = fixed_keypair();
        let payload = SignedPayload::new_unlock(nonce(), TS, agent_id());
        let sig = sign(&payload, &signing).expect("sign");

        for idx in [0usize, SIGNATURE_LENGTH / 2, SIGNATURE_LENGTH - 1] {
            let mut bad = sig;
            bad[idx] ^= 0x01;
            match verify(&payload, &bad, &verifying) {
                Err(SignedPayloadError::InvalidSignature) => {}
                other => panic!("flip at byte {idx}: expected InvalidSignature, got {other:?}"),
            }
        }
    }

    /// Required A2 test 4 (covers "cbor-stability"): two encodes of
    /// the same Rust value MUST produce byte-identical CBOR. This is
    /// the load-bearing property [`verify`] depends on — the
    /// re-serialise-then-hash path only catches tampering when the
    /// re-serialised bytes match the originally-signed bytes exactly.
    #[test]
    fn cbor_encoding_is_deterministic() {
        for payload in one_payload_per_op() {
            let bytes_1 = encode_cbor(&payload).expect("encode 1");
            let bytes_2 = encode_cbor(&payload).expect("encode 2");
            assert_eq!(
                bytes_1, bytes_2,
                "non-deterministic CBOR for {:?}",
                payload.op
            );
            // Round-trip through decode_cbor lands at the same value.
            let decoded = decode_cbor(&bytes_1).expect("decode");
            assert_eq!(decoded, payload);
        }
    }

    // ── Supplementary tests (defence in depth) ─────────────────────

    /// Signing with key A and verifying with B's pubkey fails — the
    /// signature is a property of the keypair, not the payload alone.
    #[test]
    fn verify_rejects_signature_from_wrong_keypair() {
        let (signing_a, _) = fixed_keypair();
        let signing_b = SigningKey::from_bytes(&[0x99; 32]);
        let verifying_b = signing_b.verifying_key();

        let payload = SignedPayload::new_unlock(nonce(), TS, agent_id());
        let sig_a = sign(&payload, &signing_a).expect("sign with A");

        match verify(&payload, &sig_a, &verifying_b) {
            Err(SignedPayloadError::InvalidSignature) => {}
            other => panic!("expected InvalidSignature, got {other:?}"),
        }
    }

    /// The domain separator is mixed in BEFORE the CBOR — proving
    /// that hash(domain || cbor) ≠ hash(other_domain || cbor) keeps
    /// signatures over admin payloads cryptographically distinct
    /// from any future NorthNarrow signed-payload scheme.
    #[test]
    fn signing_digest_changes_when_domain_separator_changes() {
        let payload = SignedPayload::new_unlock(nonce(), TS, agent_id());
        let digest_real = signing_digest(&payload).expect("digest");

        // Recompute the digest with a hand-changed domain separator.
        let cbor = encode_cbor(&payload).expect("encode");
        let mut h = Sha512::new();
        h.update(b"northnarrow.NOTadmin.v1"); // different prefix, same length isn't even required
        h.update(&cbor);
        let digest_alt = h.finalize();

        assert_ne!(
            digest_real.as_slice(),
            digest_alt.as_slice(),
            "domain separator change must change the digest"
        );
    }

    /// Discriminant freeze: the numeric wire values of
    /// [`OperationCode`] are part of the protocol contract. A future
    /// renumber would silently misroute operations.
    #[test]
    fn operation_code_discriminants_are_stable_on_the_wire() {
        let cases = [
            (OperationCode::Unlock, 1u8),
            (OperationCode::Shutdown, 2),
            (OperationCode::ForcePosture, 3),
            (OperationCode::RotateKeysAdd, 4),
            (OperationCode::RotateKeysRevoke, 5),
            (OperationCode::AuditRead, 6),
            // Tappa 9 (C1) additions — APPENDED, never renumber.
            (OperationCode::FimBaseline, 7),
            (OperationCode::FimReport, 8),
            // Tappa 9 (C7) — APPENDED, never renumber.
            (OperationCode::FimStatus, 9),
            // Tappa 9.5 (K1) — APPENDED, never renumber.
            (OperationCode::CanaryDeploy, 10),
            (OperationCode::CanaryList, 11),
            (OperationCode::CanaryBurn, 12),
            (OperationCode::CanaryRefresh, 13),
            // Tappa 10 (N1) — APPENDED, never renumber. Design
            // §9 reserved 10..=13 for these but the K1 canary
            // ops landed first; per append-only, Net* picks
            // 14..=17.
            (OperationCode::NetFlows, 14),
            (OperationCode::NetListeners, 15),
            (OperationCode::NetResolve, 16),
            (OperationCode::NetFingerprint, 17),
            // FIM-009 + Tappa 9.0.b — APPENDED, never renumber.
            (OperationCode::TrustedInstallerGrant, 18),
            (OperationCode::Detections, 19),
            // Tappa 9.0.c — APPENDED, never renumber.
            (OperationCode::DetectionSetStatus, 20),
            // Tappa 10.8 — APPENDED, never renumber.
            (OperationCode::ConfigOverlaySet, 21),
            // External audit CMB-016 — APPENDED, never renumber.
            (OperationCode::ResponseStatus, 22),
            (OperationCode::ResponseRelease, 23),
            (OperationCode::ResponseRestore, 24),
            // External audit ASK-009 (lab PR 213) — APPENDED, never renumber.
            (OperationCode::TelemetryStatus, 25),
            // Lab PR 222 — APPENDED, never renumber.
            (OperationCode::RemediateRansomware, 26),
            // Lot 379 — APPENDED, never renumber.
            (OperationCode::IntegrityAcknowledge, 27),
            // Lot 2.1 (S2 scaffold) — APPENDED, never renumber.
            (OperationCode::TrustedInstallerTreeGrant, 28),
        ];
        for (op, expected) in cases {
            assert_eq!(u8::from(op), expected, "{op:?}");
            assert_eq!(OperationCode::try_from(expected).expect("known code"), op);
        }
        // Out-of-range bytes surface as UnknownOperationCode.
        match OperationCode::try_from(0u8) {
            Err(SignedPayloadError::UnknownOperationCode(0)) => {}
            other => panic!("expected UnknownOperationCode(0), got {other:?}"),
        }
        match OperationCode::try_from(99u8) {
            Err(SignedPayloadError::UnknownOperationCode(99)) => {}
            other => panic!("expected UnknownOperationCode(99), got {other:?}"),
        }
    }

    #[test]
    fn config_overlay_payload_signs_verifies_and_binds_the_hash() {
        let signing = SigningKey::from_bytes(&[0x42; 32]);
        let verifying = signing.verifying_key();
        let p = SignedPayload::new_config_overlay_set(
            [7; 32],
            1_700_000_000,
            [1; 16],
            OverlayKind::ProcessCommAllowlist,
            [0xAB; 32],
            12,
        );
        let sig = sign(&p, &signing).unwrap();
        verify(&p, &sig, &verifying).unwrap();
        let mut tampered = p.clone();
        if let OperationExtra::ConfigOverlaySet(e) = &mut tampered.extra {
            e.sha256[0] ^= 1;
        }
        assert!(
            verify(&tampered, &sig, &verifying).is_err(),
            "hash is signed"
        );
        // CBOR roundtrip keeps the kind as a bare u8
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&p, &mut buf).unwrap();
        let back: SignedPayload = ciborium::de::from_reader(buf.as_slice()).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn overlay_kind_keywords_and_wire_bytes_are_stable() {
        for (k, byte, kw) in [
            (OverlayKind::FimPaths, 1u8, "fim-paths"),
            (
                OverlayKind::ProcessCommAllowlist,
                2,
                "process-comm-allowlist",
            ),
            (
                OverlayKind::NetflowCommAllowlist,
                3,
                "netflow-comm-allowlist",
            ),
            (OverlayKind::NetflowBlocklist, 4, "netflow-blocklist"),
            (OverlayKind::NetflowJa3Blocklist, 5, "netflow-ja3-blocklist"),
            (OverlayKind::MassWriteCarveout, 6, "mass-write-carveout"),
            (OverlayKind::EscalationAllow, 7, "escalation-allow"),
            (OverlayKind::CanaryReaders, 11, "canary-readers"),
            (OverlayKind::CowGuard, 12, "cow-guard"),
            (OverlayKind::ExecqHashes, 13, "execq-hashes"),
            (OverlayKind::ExecPolicy, 14, "exec-policy"),
            (OverlayKind::RulePolicy, 15, "rule-policy"),
            (OverlayKind::NoDnsAllow, 16, "nodns-allow"),
            (OverlayKind::Export, 17, "export"),
            (OverlayKind::Profile, 18, "profile"),
        ] {
            assert_eq!(u8::from(k), byte);
            assert_eq!(OverlayKind::try_from(byte).unwrap(), k);
            assert_eq!(k.keyword(), kw);
            assert_eq!(OverlayKind::from_keyword(kw), Some(k));
            assert_eq!(OverlayKind::from_keyword(&k.file_name()), Some(k));
        }
        assert!(OverlayKind::try_from(0u8).is_err());
        assert!(OverlayKind::try_from(19u8).is_err());
        assert_eq!(OverlayKind::Export.file_name(), "export.local");
        assert_eq!(OverlayKind::from_keyword("nope"), None);
    }

    /// Same discriminant-freeze guard for [`Role`], including the
    /// non-contiguous `All = 255` value.
    #[test]
    fn role_discriminants_are_stable_on_the_wire() {
        let cases = [
            (Role::Unlock, 1u8),
            (Role::Shutdown, 2),
            (Role::ForcePosture, 3),
            (Role::RotateKeys, 4),
            (Role::AuditRead, 5),
            // Tappa 9 (C1) additions — APPENDED, never renumber.
            (Role::FimManage, 6),
            (Role::FimRead, 7),
            // Tappa 9.5 (K1) — APPENDED, never renumber.
            (Role::CanaryRead, 8),
            (Role::CanaryManage, 9),
            // Tappa 10 (N1) — APPENDED, never renumber. Design
            // §9 reserved 8..=9 but K1 won them; NetRead /
            // NetManage take 10 / 11.
            (Role::NetRead, 10),
            (Role::NetManage, 11),
            // FIM-009 + Tappa 9.0.b — APPENDED, never renumber.
            (Role::TrustedInstaller, 12),
            (Role::TelemetryRead, 13),
            // Tappa 9.0.c — APPENDED, never renumber.
            (Role::Triage, 14),
            // Tappa 10.8 — APPENDED, never renumber.
            (Role::ConfigManage, 15),
            // External audit CMB-016 — APPENDED, never renumber.
            (Role::ResponseManage, 16),
            (Role::All, 255),
        ];
        for (r, expected) in cases {
            assert_eq!(u8::from(r), expected, "{r:?}");
            assert_eq!(Role::try_from(expected).expect("known role"), r);
        }
        match Role::try_from(100u8) {
            Err(SignedPayloadError::UnknownRole(100)) => {}
            other => panic!("expected UnknownRole(100), got {other:?}"),
        }
    }

    /// A hand-constructed payload with the `op` field deliberately
    /// out of sync with the `extra` variant must be rejected by
    /// [`verify`] BEFORE the Ed25519 path runs — the dispatcher in
    /// A7 will rely on this so the audit log can record a precise
    /// "operation/extra mismatch" reason rather than a vague
    /// "InvalidSignature."
    #[test]
    fn verify_rejects_op_extra_mismatch_before_signature_check() {
        // Build a malformed payload by hand (the constructors won't
        // let you produce one).
        let payload = SignedPayload {
            op: OperationCode::Unlock,
            nonce: nonce(),
            ts: TS,
            agent_id: agent_id(),
            extra: OperationExtra::Shutdown(ShutdownExtra { grace_secs: 0 }),
        };

        // Use a real key + signature so the InvalidSignature path
        // would also have a "valid" path to follow — we want to
        // prove the mismatch check fires FIRST.
        let (signing, verifying) = fixed_keypair();
        let sig = signing.sign(&signing_digest(&payload).unwrap()).to_bytes();

        match verify(&payload, &sig, &verifying) {
            Err(SignedPayloadError::OperationExtraMismatch { op, extra_op }) => {
                assert_eq!(op, OperationCode::Unlock);
                assert_eq!(extra_op, OperationCode::Shutdown);
            }
            other => panic!("expected OperationExtraMismatch first, got {other:?}"),
        }
    }

    /// External audit AUT-001: `check_op` accepts every constructor's
    /// payload for its own operation only, and refuses a hand-built
    /// payload whose `extra` belongs to another operation even when the
    /// verifier expects `payload.op`.
    #[test]
    fn check_op_binds_op_extra_and_the_expected_operation() {
        for payload in one_payload_per_op() {
            check_op(&payload, payload.op).expect("constructor payloads hold the invariant");
            let other = if payload.op == OperationCode::Unlock {
                OperationCode::Shutdown
            } else {
                OperationCode::Unlock
            };
            match check_op(&payload, other) {
                Err(SignedPayloadError::UnexpectedOperation { expected, got }) => {
                    assert_eq!(expected, other);
                    assert_eq!(got, payload.op);
                }
                r => panic!("expected UnexpectedOperation, got {r:?}"),
            }
        }
        let mismatched = SignedPayload {
            op: OperationCode::Shutdown,
            nonce: nonce(),
            ts: TS,
            agent_id: agent_id(),
            extra: OperationExtra::Unlock(UnlockExtra {}),
        };
        for expected in [OperationCode::Shutdown, OperationCode::Unlock] {
            match check_op(&mismatched, expected) {
                Err(SignedPayloadError::OperationExtraMismatch { op, extra_op }) => {
                    assert_eq!(op, OperationCode::Shutdown);
                    assert_eq!(extra_op, OperationCode::Unlock);
                }
                r => panic!("expected OperationExtraMismatch, got {r:?}"),
            }
        }
    }

    /// C1 + C7 test — focused coverage of the three FIM
    /// [`SignedPayload`] constructors (`new_fim_baseline` +
    /// `new_fim_report` + `new_fim_status`): each produces a
    /// payload whose `op` agrees with its `extra` variant tag,
    /// signs + verifies against a fresh keypair, and round-trips
    /// through cbor without bit-level drift. The other tests in
    /// this module pick up the new ops automatically via
    /// `one_payload_per_op`, but this anchors them explicitly so
    /// a future refactor that drops them from the helper still
    /// leaves the wire coverage intact.
    #[test]
    fn new_fim_constructors_round_trip_sign_and_verify() {
        let (signing, verifying) = fixed_keypair();
        for payload in [
            SignedPayload::new_fim_baseline(nonce(), TS, agent_id()),
            SignedPayload::new_fim_report(nonce(), TS, agent_id(), Some(1_700_000_000)),
            SignedPayload::new_fim_status(nonce(), TS, agent_id()),
        ] {
            // op/extra invariant holds by construction.
            assert_eq!(payload.op, payload.extra.op_code());
            // Sign-verify round-trip.
            let digest = signing_digest(&payload).expect("digest");
            let sig = signing.sign(&digest).to_bytes();
            verify(&payload, &sig, &verifying).expect("verify");
            // Cbor round-trip (no field-order drift).
            let bytes = {
                let mut v = Vec::new();
                ciborium::ser::into_writer(&payload, &mut v).expect("cbor encode");
                v
            };
            let restored: SignedPayload =
                ciborium::de::from_reader(&bytes[..]).expect("cbor decode");
            assert_eq!(restored, payload);
        }
    }

    // ── Tappa 9.5 K1 — canary wire surface ─────────────────────────

    /// K1 test #1: focused coverage of the four canary
    /// [`SignedPayload`] constructors. Each produces a payload
    /// whose `op` agrees with its `extra` variant tag, signs +
    /// verifies against a fresh keypair, and round-trips through
    /// cbor without bit-level drift. `one_payload_per_op` already
    /// iterates these implicitly via the other tests; this
    /// anchors them explicitly so a future refactor doesn't drop
    /// coverage.
    #[test]
    fn new_canary_constructors_round_trip_sign_and_verify() {
        let (signing, verifying) = fixed_keypair();
        for payload in [
            SignedPayload::new_canary_deploy(
                nonce(),
                TS,
                agent_id(),
                "decoy_aws_creds".to_string(),
                CanaryTypeWire::Credential,
                CanaryDeploymentWire::Credential {
                    path: "/root/.aws/credentials.bak".to_string(),
                    cred_family: "aws".to_string(),
                },
            ),
            SignedPayload::new_canary_list(nonce(), TS, agent_id()),
            SignedPayload::new_canary_burn(nonce(), TS, agent_id(), "9f3c8a01b2c3d4e5".to_string()),
            SignedPayload::new_canary_refresh(
                nonce(),
                TS,
                agent_id(),
                "9f3c8a01b2c3d4e5".to_string(),
            ),
        ] {
            assert_eq!(payload.op, payload.extra.op_code());
            let digest = signing_digest(&payload).expect("digest");
            let sig = signing.sign(&digest).to_bytes();
            verify(&payload, &sig, &verifying).expect("verify");
            let bytes = {
                let mut v = Vec::new();
                ciborium::ser::into_writer(&payload, &mut v).expect("cbor encode");
                v
            };
            let restored: SignedPayload =
                ciborium::de::from_reader(&bytes[..]).expect("cbor decode");
            assert_eq!(restored, payload);
        }
    }

    /// K1 test #2: [`CanaryTypeWire`] discriminant freeze. Same
    /// shape as `operation_code_discriminants_are_stable_on_the_wire`
    /// — wire-byte stability is a protocol contract; a future
    /// renumber would silently misroute deploy intents.
    #[test]
    fn canary_type_discriminants_lock_in() {
        let cases = [
            (CanaryTypeWire::File, 1u8),
            (CanaryTypeWire::Process, 2),
            (CanaryTypeWire::Network, 3),
            (CanaryTypeWire::Credential, 4),
        ];
        for (ct, expected) in cases {
            assert_eq!(u8::from(ct), expected, "{ct:?}");
            assert_eq!(CanaryTypeWire::try_from(expected).expect("known type"), ct);
        }
    }

    /// K1 test #3: out-of-range canary-type wire bytes surface
    /// as `UnknownCanaryType`. Mirrors the existing
    /// `UnknownOperationCode` + `UnknownRole` error-path tests.
    #[test]
    fn canary_type_try_from_rejects_unknown() {
        match CanaryTypeWire::try_from(0u8) {
            Err(SignedPayloadError::UnknownCanaryType(0)) => {}
            other => panic!("expected UnknownCanaryType(0), got {other:?}"),
        }
        match CanaryTypeWire::try_from(99u8) {
            Err(SignedPayloadError::UnknownCanaryType(99)) => {}
            other => panic!("expected UnknownCanaryType(99), got {other:?}"),
        }
    }

    /// K1 test #4: `CanaryDeployExtra` round-trips through CBOR
    /// for all 4 deployment-variant shapes. Anchors the wire-byte
    /// stability of the discriminated union — a variant reorder
    /// would silently change the on-wire tag and break agent
    /// dispatch.
    #[test]
    fn canary_deployment_round_trips_via_cbor() {
        let cases = [
            CanaryDeploymentWire::File {
                path: "/tmp/decoy.txt".to_string(),
                template: None,
            },
            CanaryDeploymentWire::Process {
                path: "/usr/local/bin/sysadmin-helper".to_string(),
                fake_arg0: "sysadmin-helper --serve".to_string(),
            },
            CanaryDeploymentWire::Network {
                bind_addr: "0.0.0.0".to_string(),
                bind_port: 4444,
            },
            CanaryDeploymentWire::Credential {
                path: "/root/.aws/credentials.bak".to_string(),
                cred_family: "aws".to_string(),
            },
        ];
        for original in cases {
            let bytes = {
                let mut v = Vec::new();
                ciborium::ser::into_writer(&original, &mut v).expect("cbor encode");
                v
            };
            let restored: CanaryDeploymentWire =
                ciborium::de::from_reader(&bytes[..]).expect("cbor decode");
            assert_eq!(restored, original);
        }
    }

    /// N1 dedicated test — each of the four new [`SignedPayload`]
    /// constructors (`new_net_flows` / `new_net_listeners` /
    /// `new_net_resolve` / `new_net_fingerprint`) produces a payload
    /// that sign+verify round-trips cleanly. The shared
    /// `one_payload_per_op` array already includes all four, so the
    /// existing `sign_and_verify_round_trip_for_every_operation_code`
    /// and `cbor_encoding_is_deterministic` tests cover them silently.
    /// This test is the explicit "did the dedicated constructors
    /// land?" anchor that names them by function.
    #[test]
    fn net_op_constructors_round_trip_sign_and_verify() {
        let (signing, verifying) = fixed_keypair();
        let payloads = [
            SignedPayload::new_net_flows(nonce(), TS, agent_id(), None),
            SignedPayload::new_net_flows(nonce(), TS, agent_id(), Some(1_700_000_000)),
            SignedPayload::new_net_listeners(nonce(), TS, agent_id()),
            SignedPayload::new_net_resolve(nonce(), TS, agent_id(), "1.2.3.4".to_string()),
            SignedPayload::new_net_resolve(nonce(), TS, agent_id(), "2001:db8::1".to_string()),
            SignedPayload::new_net_fingerprint(
                nonce(),
                TS,
                agent_id(),
                "9f3c1a2b4d5e6f70a1b2c3d4e5f60718".to_string(),
            ),
        ];
        for payload in payloads {
            let sig = sign(&payload, &signing).expect("sign");
            verify(&payload, &sig, &verifying).expect("verify");
            // Anchor the op/extra invariant explicitly: the
            // discriminated-union pair check is the difference
            // between a well-formed CBOR record and an authentic
            // operator intent.
            assert_eq!(payload.op, payload.extra.op_code());
        }
    }

    /// External audit AUT-011 (NN-AUD-249, declined: ciborium 0.2.2 caps
    /// recursion at 256 levels in `from_reader`, on values skipped through
    /// `IgnoredAny` too). This pins the premise of the decline, so a
    /// ciborium upgrade that drops the limit fails here instead of turning
    /// a deep marker into a stack overflow of the watchdog: 10,000 nested
    /// one-element arrays are `RecursionLimitExceeded`, decoded as a value
    /// and as the unknown field of a payload, which serde skips. The
    /// `shutdown_marker` fuzz target replays a nested payload through the
    /// watchdog's marker check (`fuzz/regressions/shutdown_marker/`).
    #[test]
    fn decode_cbor_rejects_deeply_nested_input() {
        let nested = alloc::vec![0x81u8; 10_000];
        assert!(matches!(
            ciborium::de::from_reader::<ciborium::Value, _>(&nested[..]),
            Err(ciborium::de::Error::RecursionLimitExceeded)
        ));
        // {"x": [[[…]]]}: a map of one pair, the text key "x", then the arrays
        let mut payload = alloc::vec![0xA1, 0x61, b'x'];
        payload.extend_from_slice(&nested);
        payload.push(0x00);
        match decode_cbor(&payload) {
            Err(SignedPayloadError::Cbor(m)) => {
                assert!(m.contains("RecursionLimitExceeded"), "{m}")
            }
            other => panic!("{other:?}"),
        }
    }

    /// Lab PR 230 (D0 of the dependency plan): Ed25519 and the admin
    /// signing digest as computed today, pinned before the ed25519-dalek 3
    /// and sha2 0.11 bump. The bump must pass these unchanged. Values
    /// recomputed outside the repository (OpenSSL).
    mod crypto_vectors {
        use super::*;

        const VK_0X42: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
        const RAW_MSG: &[u8] = b"NorthNarrow KAT v1";
        const RAW_SIG: &str = concat!(
            "cb2798ed67378e667e1df74103527815c1d4908f1d71014cd34ac4381789103677e1038bde9bab20",
            "fb1048cb8dd70e6db44f86fe49abe2c0acc0f9e84b09d20a",
        );
        /// `new_unlock([0xAB; 32], 1_710_000_000, [0xCD; 16])`.
        const UNLOCK_CBOR: &str = concat!(
            "a5626f7001656e6f6e6365982018ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab",
            "18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab18ab6274731a65",
            "ec8780686167656e745f69649018cd18cd18cd18cd18cd18cd18cd18cd18cd18cd18cd18cd18cd18cd",
            "18cd18cd656578747261a166556e6c6f636ba0",
        );
        /// SHA-512(`northnarrow.admin.v1` ‖ [`UNLOCK_CBOR`]).
        const UNLOCK_DIGEST: &str = concat!(
            "dd03d00b2e323336a5fecf4c45cca505011a917df2591b88de966795ecee33b4dca2433713675e4b",
            "a82631838c672ee22596c78997d2953c9492bc5b0149396d",
        );
        const UNLOCK_SIG: &str = concat!(
            "d4ba7643b191d41519cd437ca54f3629c3ece62fdd25fae2a9422eafab15d70620643a4d1e83918d",
            "dbbc765290524fc1aca6d3a73487a4f88eb9b58a96a7fa00",
        );

        fn sig_bytes(h: &str) -> [u8; SIGNATURE_LENGTH] {
            hex::decode(h).unwrap().try_into().unwrap()
        }

        /// Protects: a seed's key and its signatures are the same bytes before and after the bump.
        #[test]
        fn ed25519_seed_vector_is_pinned() {
            let (signing, verifying) = fixed_keypair();
            assert_eq!(hex::encode(verifying.to_bytes()), VK_0X42);
            // RFC 8032 signs deterministically; the stored signature verifies
            // under `verify_strict`, a flipped bit does not.
            let sig: Signature = signing.sign(RAW_MSG);
            assert_eq!(hex::encode(sig.to_bytes()), RAW_SIG);
            let stored = Signature::from_bytes(&sig_bytes(RAW_SIG));
            verifying.verify_strict(RAW_MSG, &stored).unwrap();
            let mut bad = sig_bytes(RAW_SIG);
            bad[0] ^= 1;
            assert!(
                verifying
                    .verify_strict(RAW_MSG, &Signature::from_bytes(&bad))
                    .is_err()
            );
        }

        /// Protects: a signed admin payload stored before the bump must verify after it.
        #[test]
        fn admin_payload_signature_is_pinned() {
            let (signing, verifying) = fixed_keypair();
            let payload = SignedPayload::new_unlock(nonce(), TS, agent_id());
            // the CBOR, the SHA-512 signing digest, the signature; then the stored pair verifies
            assert_eq!(hex::encode(encode_cbor(&payload).unwrap()), UNLOCK_CBOR);
            assert_eq!(
                hex::encode(signing_digest(&payload).unwrap()),
                UNLOCK_DIGEST
            );
            assert_eq!(hex::encode(sign(&payload, &signing).unwrap()), UNLOCK_SIG);
            let stored = decode_cbor(&hex::decode(UNLOCK_CBOR).unwrap()).unwrap();
            verify(&stored, &sig_bytes(UNLOCK_SIG), &verifying).unwrap();
        }
    }
}
